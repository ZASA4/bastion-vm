#include "bvm_temporal.h"

#include <cstring>
#include <queue>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace {

inline void copy_name(char dst[BVM_TEMPORAL_NAME_LEN], const char* src) {
  std::memset(dst, 0, BVM_TEMPORAL_NAME_LEN);
  if (src == nullptr) return;
  const size_t n = std::strlen(src);
  const size_t c = n < (BVM_TEMPORAL_NAME_LEN - 1u) ? n : (BVM_TEMPORAL_NAME_LEN - 1u);
  if (c > 0) std::memcpy(dst, src, c);
}

inline bool name_eq(const char a[BVM_TEMPORAL_NAME_LEN], const char* b) {
  return b != nullptr && std::strncmp(a, b, BVM_TEMPORAL_NAME_LEN) == 0;
}

inline bool in_window(uint64_t now_ms, uint64_t past_ms, uint64_t window_ms) {
  if (window_ms == 0) return true;
  if (now_ms < past_ms) return true;
  return (now_ms - past_ms) <= window_ms;
}

uint16_t count_in_window(const bvm_temporal_state_t& st, uint64_t now_ms, uint64_t window_ms) {
  uint16_t cnt = 0;
  for (uint16_t i = 0; i < st.hist_count; ++i) {
    if (in_window(now_ms, st.hist_ms[i], window_ms)) ++cnt;
  }
  return cnt;
}

void push_hist(bvm_temporal_state_t& st, uint64_t now_ms) {
  st.hist_ms[st.hist_head] = now_ms;
  st.hist_head = static_cast<uint16_t>((st.hist_head + 1u) % BVM_TEMPORAL_MAX_HIST);
  if (st.hist_count < BVM_TEMPORAL_MAX_HIST) ++st.hist_count;
}

}  // namespace

extern "C" {

BVM_API void bvm_temporal_init(bvm_temporal_engine_t* eng) {
  if (eng == nullptr) return;
  std::memset(eng, 0, sizeof(*eng));
}

BVM_API void bvm_temporal_reset(bvm_temporal_engine_t* eng) {
  if (eng == nullptr) return;
  std::memset(eng->states, 0, sizeof(eng->states));
}

BVM_API int32_t bvm_temporal_add_never_after(bvm_temporal_engine_t* eng,
                                             const char* tool_a,
                                             const char* tool_b,
                                             uint64_t window_ms) {
  if (eng == nullptr || tool_a == nullptr || tool_b == nullptr) return BVM_ERR_INVALID_ARG;
  if (eng->rule_count >= BVM_TEMPORAL_MAX_RULES) return BVM_ERR_BUFFER_TOO_SMALL;
  bvm_temporal_rule_t& r = eng->rules[eng->rule_count++];
  std::memset(&r, 0, sizeof(r));
  r.kind = BVM_LTL_NEVER_AFTER;
  r.active = 1;
  r.window_ms = window_ms;
  copy_name(r.tool_a, tool_a);
  copy_name(r.tool_b, tool_b);
  return BVM_OK;
}

BVM_API int32_t bvm_temporal_add_require_between(bvm_temporal_engine_t* eng,
                                                 const char* tool_a,
                                                 const char* guard_tool,
                                                 const char* tool_b,
                                                 uint64_t window_ms) {
  if (eng == nullptr || tool_a == nullptr || guard_tool == nullptr || tool_b == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  if (eng->rule_count >= BVM_TEMPORAL_MAX_RULES) return BVM_ERR_BUFFER_TOO_SMALL;
  bvm_temporal_rule_t& r = eng->rules[eng->rule_count++];
  std::memset(&r, 0, sizeof(r));
  r.kind = BVM_LTL_REQUIRE_BETWEEN;
  r.active = 1;
  r.window_ms = window_ms;
  copy_name(r.tool_a, tool_a);
  copy_name(r.tool_g, guard_tool);
  copy_name(r.tool_b, tool_b);
  return BVM_OK;
}

BVM_API int32_t bvm_temporal_add_rate_window(bvm_temporal_engine_t* eng,
                                             const char* tool_a,
                                             uint16_t max_k,
                                             uint64_t window_ms) {
  if (eng == nullptr || tool_a == nullptr || max_k == 0 || max_k > BVM_TEMPORAL_MAX_HIST) {
    return BVM_ERR_INVALID_ARG;
  }
  if (eng->rule_count >= BVM_TEMPORAL_MAX_RULES) return BVM_ERR_BUFFER_TOO_SMALL;
  bvm_temporal_rule_t& r = eng->rules[eng->rule_count++];
  std::memset(&r, 0, sizeof(r));
  r.kind = BVM_LTL_RATE_WINDOW;
  r.active = 1;
  r.max_k = max_k;
  r.window_ms = window_ms;
  copy_name(r.tool_a, tool_a);
  return BVM_OK;
}

BVM_API int32_t bvm_temporal_step(bvm_temporal_engine_t* eng,
                                  const char* tool,
                                  uint64_t now_ms,
                                  uint32_t* out_violated_rule) {
  if (eng == nullptr || tool == nullptr) return BVM_ERR_INVALID_ARG;
  for (uint32_t i = 0; i < eng->rule_count; ++i) {
    const bvm_temporal_rule_t& r = eng->rules[i];
    if (!r.active) continue;
    const bvm_temporal_state_t& st = eng->states[i];
    if (r.kind == BVM_LTL_NEVER_AFTER) {
      if (name_eq(r.tool_a, tool) && st.seen_b && in_window(now_ms, st.last_b_ms, r.window_ms)) {
        if (out_violated_rule != nullptr) *out_violated_rule = i;
        return BVM_ERR_TEMPORAL;
      }
    } else if (r.kind == BVM_LTL_REQUIRE_BETWEEN) {
      if (name_eq(r.tool_a, tool) && st.seen_b && !st.guard_ok &&
          in_window(now_ms, st.last_b_ms, r.window_ms)) {
        if (out_violated_rule != nullptr) *out_violated_rule = i;
        return BVM_ERR_TEMPORAL;
      }
    } else if (r.kind == BVM_LTL_RATE_WINDOW) {
      if (name_eq(r.tool_a, tool) && count_in_window(st, now_ms, r.window_ms) >= r.max_k) {
        if (out_violated_rule != nullptr) *out_violated_rule = i;
        return BVM_ERR_TEMPORAL;
      }
    }
  }
  // Commit state transition only after all invariants pass.
  for (uint32_t i = 0; i < eng->rule_count; ++i) {
    const bvm_temporal_rule_t& r = eng->rules[i];
    if (!r.active) continue;
    bvm_temporal_state_t& st = eng->states[i];
    if (r.kind == BVM_LTL_NEVER_AFTER) {
      if (name_eq(r.tool_b, tool)) { st.seen_b = 1; st.last_b_ms = now_ms; }
    } else if (r.kind == BVM_LTL_REQUIRE_BETWEEN) {
      if (name_eq(r.tool_b, tool)) { st.seen_b = 1; st.guard_ok = 0; st.last_b_ms = now_ms; }
      else if (name_eq(r.tool_g, tool) && st.seen_b) { st.guard_ok = 1; }
    } else if (r.kind == BVM_LTL_RATE_WINDOW) {
      if (name_eq(r.tool_a, tool)) push_hist(st, now_ms);
    }
  }
  return BVM_OK;
}

BVM_API int32_t bvm_temporal_find_counterexample(const bvm_temporal_engine_t* eng,
                                                 const bvm_temporal_edge_t* edges,
                                                 size_t edge_count,
                                                 const char* start_tool,
                                                 bvm_temporal_trace_t* out_trace) {
  if (eng == nullptr || start_tool == nullptr || out_trace == nullptr ||
      (edge_count > 0 && edges == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::memset(out_trace, 0, sizeof(*out_trace));
  struct Node {
    std::string tool;
    uint32_t mask;
    std::vector<std::string> path;
  };
  auto check_mask = [&](const std::string& t, uint32_t& mask, uint32_t& violated) -> bool {
    for (uint32_t i = 0; i < eng->rule_count; ++i) {
      const bvm_temporal_rule_t& r = eng->rules[i];
      if (!r.active || r.kind == BVM_LTL_RATE_WINDOW) continue;
      const uint32_t bbit = 1u << (i * 2u);
      const uint32_t gbit = 1u << (i * 2u + 1u);
      if (r.kind == BVM_LTL_NEVER_AFTER && name_eq(r.tool_a, t.c_str()) && (mask & bbit)) {
        violated = i; return true;
      }
      if (r.kind == BVM_LTL_REQUIRE_BETWEEN && name_eq(r.tool_a, t.c_str()) &&
          (mask & bbit) && !(mask & gbit)) {
        violated = i; return true;
      }
    }
    for (uint32_t i = 0; i < eng->rule_count; ++i) {
      const bvm_temporal_rule_t& r = eng->rules[i];
      if (!r.active || r.kind == BVM_LTL_RATE_WINDOW) continue;
      const uint32_t bbit = 1u << (i * 2u);
      const uint32_t gbit = 1u << (i * 2u + 1u);
      if (r.kind == BVM_LTL_NEVER_AFTER && name_eq(r.tool_b, t.c_str())) mask |= bbit;
      if (r.kind == BVM_LTL_REQUIRE_BETWEEN) {
        if (name_eq(r.tool_b, t.c_str())) { mask |= bbit; mask &= ~gbit; }
        else if (name_eq(r.tool_g, t.c_str()) && (mask & bbit)) mask |= gbit;
      }
    }
    return false;
  };

  std::queue<Node> q;
  std::set<std::pair<std::string, uint32_t>> vis;
  uint32_t init_mask = 0, vio = 0;
  if (check_mask(start_tool, init_mask, vio)) {
    out_trace->found = 1; out_trace->violated_rule = vio; out_trace->step_count = 1;
    copy_name(out_trace->steps[0], start_tool);
    return BVM_OK;
  }
  q.push(Node{start_tool, init_mask, {start_tool}});
  vis.emplace(start_tool, init_mask);

  while (!q.empty()) {
    Node cur = std::move(q.front()); q.pop();
    if (cur.path.size() >= BVM_TEMPORAL_MAX_TRACE) continue;
    for (size_t e = 0; e < edge_count; ++e) {
      if (edges[e].from_tool == nullptr || edges[e].to_tool == nullptr) continue;
      if (cur.tool != edges[e].from_tool) continue;
      uint32_t nm = cur.mask;
      if (check_mask(edges[e].to_tool, nm, vio)) {
        out_trace->found = 1; out_trace->violated_rule = vio;
        out_trace->step_count = static_cast<uint32_t>(cur.path.size() + 1u);
        for (size_t s = 0; s < cur.path.size(); ++s) copy_name(out_trace->steps[s], cur.path[s].c_str());
        copy_name(out_trace->steps[cur.path.size()], edges[e].to_tool);
        return BVM_OK;
      }
      auto key = std::make_pair(std::string(edges[e].to_tool), nm);
      if (vis.insert(key).second) {
        auto np = cur.path; np.push_back(edges[e].to_tool);
        q.push(Node{edges[e].to_tool, nm, std::move(np)});
      }
    }
  }
  return BVM_OK;
}

}  // extern "C"
