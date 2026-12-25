#include "bvm_budget.h"
#include "bvm_crypto.h"

#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>

struct TenantState {
  bvm_budget_policy_t policy{};
  double spent_usd = 0.0;
  uint64_t spent_tokens = 0;
  uint64_t ts_ring[1024]{};
  size_t ts_head = 0;
  size_t ts_count = 0;
  std::deque<uint64_t> timestamps;
  std::deque<uint64_t> recent_sigs;
  bool configured = false;
};

struct bvm_budget_engine {
  mutable std::mutex mu;
  std::unordered_map<std::string, TenantState> tenants;
};

namespace {

uint64_t sig_hash64(const char* s) {
  if (s == nullptr || s[0] == '\0') return 0;
  uint8_t h[32]{};
  bvm_sha256(reinterpret_cast<const uint8_t*>(s), std::strlen(s), h);
  uint64_t v = 0;
  std::memcpy(&v, h, sizeof(v));
  return v;
}

bool is_cyclic_loop(const std::deque<uint64_t>& ring) {
  const size_t n = ring.size();
  if (n >= 4) {
    // Detect A -> B -> A -> B cycle
    if (ring[n - 1] == ring[n - 3] && ring[n - 2] == ring[n - 4] &&
        ring[n - 1] != 0 && ring[n - 2] != 0) {
      return true;
    }
  }
  if (n >= 3) {
    // Detect A -> A -> A tight loop
    if (ring[n - 1] == ring[n - 2] && ring[n - 2] == ring[n - 3] && ring[n - 1] != 0) {
      return true;
    }
  }
  return false;
}

}  // namespace

extern "C" {

BVM_API bvm_budget_engine_t* bvm_budget_create(void) {
  return new bvm_budget_engine();
}

BVM_API void bvm_budget_destroy(bvm_budget_engine_t* eng) {
  delete eng;
}

BVM_API int32_t bvm_budget_configure_tenant(bvm_budget_engine_t* eng,
                                            const char* tenant_id,
                                            const bvm_budget_policy_t* policy) {
  if (eng == nullptr || tenant_id == nullptr || policy == nullptr) return BVM_ERR_INVALID_ARG;
  if (policy->max_usd < 0.0) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(eng->mu);
  TenantState& st = eng->tenants[tenant_id];
  st.policy = *policy;
  st.configured = true;
  return BVM_OK;
}

BVM_API int32_t bvm_budget_check_and_charge(bvm_budget_engine_t* eng,
                                            const char* tenant_id,
                                            uint64_t now_sec,
                                            uint64_t tokens,
                                            double usd_cost,
                                            const char* call_signature) {
  if (eng == nullptr || tenant_id == nullptr || usd_cost < 0.0) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(eng->mu);
  auto it = eng->tenants.find(tenant_id);
  if (it == eng->tenants.end() || !it->second.configured) return BVM_ERR_NOT_FOUND;
  TenantState& st = it->second;

  // 1. Sliding-window rate limit (O(1) zero-malloc ring buffer for <= 1024 req/window)
  const bool use_ring = (st.policy.window_sec > 0 && st.policy.max_req_per_window > 0 &&
                         st.policy.max_req_per_window <= 1024u);
  if (use_ring) {
    while (st.ts_count > 0 &&
           now_sec >= st.ts_ring[st.ts_head] + st.policy.window_sec) {
      st.ts_head = (st.ts_head + 1u) & 1023u;
      --st.ts_count;
    }
    if (st.ts_count >= st.policy.max_req_per_window) {
      return BVM_ERR_RATE_LIMIT;
    }
  } else if (st.policy.window_sec > 0 && st.policy.max_req_per_window > 0) {
    while (!st.timestamps.empty() &&
           now_sec >= st.timestamps.front() + st.policy.window_sec) {
      st.timestamps.pop_front();
    }
    if (st.timestamps.size() >= st.policy.max_req_per_window) {
      return BVM_ERR_RATE_LIMIT;
    }
  }

  // 2. Hard USD & token budget cap (atomic check before charging -> 0 overspend)
  if (st.spent_usd + usd_cost > st.policy.max_usd + 1e-12) {
    return BVM_ERR_BUDGET_EXCEEDED;
  }
  if (st.policy.max_tokens > 0 && st.spent_tokens + tokens > st.policy.max_tokens) {
    return BVM_ERR_BUDGET_EXCEEDED;
  }

  // 3. Cyclic loop detector (A->B->A->B or A->A->A)
  if (call_signature != nullptr && call_signature[0] != '\0') {
    const uint64_t h = sig_hash64(call_signature);
    st.recent_sigs.push_back(h);
    if (st.recent_sigs.size() > 8) st.recent_sigs.pop_front();
    if (is_cyclic_loop(st.recent_sigs)) return BVM_ERR_LOOP_DETECTED;
  }

  if (use_ring) {
    st.ts_ring[(st.ts_head + st.ts_count) & 1023u] = now_sec;
    ++st.ts_count;
  } else if (st.policy.window_sec > 0 && st.policy.max_req_per_window > 0) {
    st.timestamps.push_back(now_sec);
  }
  st.spent_usd += usd_cost;
  st.spent_tokens += tokens;
  return BVM_OK;
}

BVM_API int32_t bvm_budget_get_spend(const bvm_budget_engine_t* eng,
                                     const char* tenant_id,
                                     double* out_usd,
                                     uint64_t* out_tokens) {
  if (eng == nullptr || tenant_id == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(eng->mu);
  auto it = eng->tenants.find(tenant_id);
  if (it == eng->tenants.end()) return BVM_ERR_NOT_FOUND;
  if (out_usd != nullptr) *out_usd = it->second.spent_usd;
  if (out_tokens != nullptr) *out_tokens = it->second.spent_tokens;
  return BVM_OK;
}

BVM_API uint8_t bvm_route_complexity(size_t prompt_bytes,
                                     uint32_t taint_level,
                                     int requires_tools) {
  // Sovereign CONFIDENTIAL/SECRET prompts always route to local Ollama ($0).
  if (taint_level >= 2) return BVM_ROUTE_LOCAL_OLLAMA;
  if (!requires_tools && prompt_bytes <= 1024) return BVM_ROUTE_LOCAL_OLLAMA;
  if (prompt_bytes <= 8192 && !requires_tools) return BVM_ROUTE_CLOUD_STANDARD;
  return BVM_ROUTE_CLOUD_FRONTIER;
}

}  // extern "C"
