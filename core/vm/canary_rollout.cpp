#include "bvm_rollout.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <mutex>
#include <vector>

namespace {

uint32_t bucket_100(const char* tenant, const char* req_id) {
  uint64_t h = 1469598103934665603ULL;
  auto mix = [&](const char* s) {
    if (s == nullptr) return;
    for (size_t i = 0; s[i] != '\0'; ++i) {
      h ^= static_cast<uint8_t>(s[i]);
      h *= 1099511628211ULL;
    }
  };
  mix(tenant);
  h ^= 0xffULL;
  h *= 1099511628211ULL;
  mix(req_id);
  h ^= h >> 30;
  h *= 0xbf58476d1ce4e5b9ULL;
  h ^= h >> 27;
  return static_cast<uint32_t>(h % 100ULL);
}

void log_rollback_event(bvm_ledger_t* ledger, const char* tenant, uint64_t canary_ver) {
  if (ledger == nullptr) return;
  const uint64_t now = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
  uint8_t payload[16]{};
  std::memcpy(payload, "ROLLBACK", 8);
  std::memcpy(payload + 8, &canary_ver, 8);
  bvm_ledger_receipt_t rec{};
  bvm_ledger_append(ledger, now, 1u, tenant != nullptr ? tenant : "cluster",
                    "rollout_auto_rollback", payload, sizeof(payload), &rec);
}

}  // namespace

struct bvm_rollout {
  mutable std::mutex mu;
  bvm_rollout_cfg_t cfg{};
  bvm_policy_bundle_t stable{};
  bvm_policy_bundle_t canary{};
  uint32_t state = BVM_ROLLOUT_IDLE;
  uint32_t canary_pct = 0;
  uint64_t stable_total = 0;
  uint64_t stable_denied = 0;
  uint64_t canary_total = 0;
  uint64_t canary_denied = 0;
  uint32_t rollback_count = 0;
  std::array<double, 256> lat_ring{};
  size_t lat_count = 0;
  size_t lat_pos = 0;
};

static double calc_p99(const bvm_rollout* r) {
  if (r->lat_count == 0) return 0.0;
  std::vector<double> tmp(r->lat_ring.begin(), r->lat_ring.begin() + static_cast<std::ptrdiff_t>(r->lat_count));
  std::sort(tmp.begin(), tmp.end());
  size_t idx = (tmp.size() * 99u) / 100u;
  if (idx >= tmp.size()) idx = tmp.size() - 1u;
  return tmp[idx];
}

extern "C" {

BVM_API bvm_rollout_t* bvm_rollout_create(const bvm_policy_bundle_t* stable_bundle,
                                          const bvm_rollout_cfg_t* cfg) {
  if (stable_bundle == nullptr || cfg == nullptr) return nullptr;
  if (bvm_bundle_verify(stable_bundle, cfg->trusted_pk) != BVM_OK) return nullptr;
  auto* r = new bvm_rollout();
  r->cfg = *cfg;
  r->stable = *stable_bundle;
  if (r->cfg.min_samples == 0) r->cfg.min_samples = 10u;
  return r;
}

BVM_API void bvm_rollout_destroy(bvm_rollout_t* r) {
  delete r;
}

BVM_API int32_t bvm_rollout_start_canary(bvm_rollout_t* r,
                                         const bvm_policy_bundle_t* candidate_bundle,
                                         uint32_t initial_pct) {
  if (r == nullptr || candidate_bundle == nullptr || initial_pct > 100u) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(r->mu);
  const int32_t vr = bvm_bundle_verify(candidate_bundle, r->cfg.trusted_pk);
  if (vr != BVM_OK) return vr;
  if (candidate_bundle->bundle_version <= r->stable.bundle_version) return BVM_ERR_DOWNGRADE;
  r->canary = *candidate_bundle;
  r->canary_pct = initial_pct;
  r->state = BVM_ROLLOUT_CANARY;
  r->stable_total = 0; r->stable_denied = 0;
  r->canary_total = 0; r->canary_denied = 0;
  r->lat_count = 0; r->lat_pos = 0;
  return BVM_OK;
}

BVM_API int32_t bvm_rollout_set_pct(bvm_rollout_t* r, uint32_t pct) {
  if (r == nullptr || pct > 100u) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(r->mu);
  if (r->state != BVM_ROLLOUT_CANARY) return BVM_ERR_CONFLICT;
  r->canary_pct = pct;
  return BVM_OK;
}

BVM_API int32_t bvm_rollout_promote(bvm_rollout_t* r) {
  if (r == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(r->mu);
  if (r->state != BVM_ROLLOUT_CANARY) return BVM_ERR_CONFLICT;
  r->stable = r->canary;
  r->canary_pct = 0;
  r->state = BVM_ROLLOUT_PROMOTED;
  return BVM_OK;
}

BVM_API int32_t bvm_rollout_rollback(bvm_rollout_t* r, bvm_ledger_t* ledger) {
  if (r == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(r->mu);
  const uint64_t cver = r->canary.bundle_version;
  r->canary_pct = 0;
  r->state = BVM_ROLLOUT_ROLLED_BACK;
  ++r->rollback_count;
  log_rollback_event(ledger, r->stable.tenant_id, cver);
  return BVM_OK;
}

BVM_API int32_t bvm_rollout_eval(bvm_rollout_t* r,
                                 const char* tenant_id,
                                 const char* request_id,
                                 const bvm_request_ctx_t* ctx,
                                 uint32_t max_fuel,
                                 double observed_latency_us,
                                 bvm_ledger_t* ledger,
                                 bvm_exec_result_t* out_res,
                                 int* out_used_canary) {
  if (r == nullptr || ctx == nullptr || out_res == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(r->mu);
  const bool use_canary = (r->state == BVM_ROLLOUT_CANARY) &&
                          (bucket_100(tenant_id, request_id) < r->canary_pct);
  const bvm_program_t* prog = use_canary ? &r->canary.program : &r->stable.program;
  const int32_t rc = bvm_exec(prog, ctx, max_fuel, out_res);
  if (out_used_canary != nullptr) *out_used_canary = use_canary ? 1 : 0;

  const bool denied = (rc != BVM_OK || out_res->verdict == BVM_VERDICT_DENY);
  if (use_canary) {
    ++r->canary_total;
    if (denied) ++r->canary_denied;
    r->lat_ring[r->lat_pos] = observed_latency_us;
    r->lat_pos = (r->lat_pos + 1u) % r->lat_ring.size();
    if (r->lat_count < r->lat_ring.size()) ++r->lat_count;

    if (r->canary_total >= r->cfg.min_samples) {
      const double s_rate = (r->stable_total > 0)
          ? static_cast<double>(r->stable_denied) / static_cast<double>(r->stable_total)
          : 0.0;
      const double c_rate = static_cast<double>(r->canary_denied) / static_cast<double>(r->canary_total);
      const double p99 = calc_p99(r);
      const bool deny_spike = (r->cfg.max_deny_rate_delta > 0.0) &&
                              ((c_rate - s_rate) > r->cfg.max_deny_rate_delta);
      const bool lat_spike = (r->cfg.max_p99_us > 0.0) && (p99 > r->cfg.max_p99_us);
      if (deny_spike || lat_spike) {
        const uint64_t cver = r->canary.bundle_version;
        r->canary_pct = 0;
        r->state = BVM_ROLLOUT_ROLLED_BACK;
        ++r->rollback_count;
        log_rollback_event(ledger, tenant_id, cver);
        if (out_used_canary != nullptr) *out_used_canary = 0;
        return bvm_exec(&r->stable.program, ctx, max_fuel, out_res);
      }
    }
  } else {
    ++r->stable_total;
    if (denied) ++r->stable_denied;
  }
  return rc;
}

BVM_API int32_t bvm_rollout_stats(const bvm_rollout_t* r, bvm_rollout_stats_t* out) {
  if (r == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(r->mu);
  std::memset(out, 0, sizeof(*out));
  out->state = r->state;
  out->canary_pct = r->canary_pct;
  out->stable_total = r->stable_total;
  out->stable_denied = r->stable_denied;
  out->canary_total = r->canary_total;
  out->canary_denied = r->canary_denied;
  out->canary_p99_us = calc_p99(r);
  out->rollback_count = r->rollback_count;
  out->stable_version = r->stable.bundle_version;
  out->canary_version = r->canary.bundle_version;
  return BVM_OK;
}

}  // extern "C"
