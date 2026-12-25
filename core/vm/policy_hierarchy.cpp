#include "bvm_hierarchy.h"

#include <cstring>

namespace {

inline int verdict_severity(uint8_t v) {
  if (v == BVM_VERDICT_ALLOW) return 0;
  if (v == BVM_VERDICT_REQUIRE_APPROVAL) return 1;
  return 2;  // DENY
}

}  // namespace

extern "C" {

BVM_API void bvm_hierarchy_init(bvm_hierarchy_t* h) {
  if (h == nullptr) return;
  std::memset(h, 0, sizeof(*h));
}

BVM_API int32_t bvm_hierarchy_set_tier(bvm_hierarchy_t* h,
                                       uint8_t tier,
                                       const bvm_program_t* prog) {
  if (h == nullptr || prog == nullptr || tier > BVM_POLICY_TIER_AGENT) {
    return BVM_ERR_INVALID_ARG;
  }
  const int32_t st = bvm_validate_program(prog);
  if (st != BVM_OK) return st;
  h->tiers[tier] = *prog;
  h->has_tier[tier] = 1u;
  return BVM_OK;
}

BVM_API int32_t bvm_hierarchy_eval(const bvm_hierarchy_t* h,
                                   const bvm_request_ctx_t* ctx,
                                   uint32_t max_fuel,
                                   bvm_hierarchy_result_t* out) {
  if (h == nullptr || ctx == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  uint8_t eff = BVM_VERDICT_ALLOW;
  int eff_sev = 0;
  uint8_t dec_tier = BVM_POLICY_TIER_ORG_ROOT;
  bool any_set = false;
  for (uint8_t t = 0; t < 3u; ++t) {
    if (!h->has_tier[t]) {
      out->tier_verdicts[t] = BVM_VERDICT_ALLOW;
      continue;
    }
    any_set = true;
    bvm_exec_result_t r{};
    const int32_t st = bvm_exec(&h->tiers[t], ctx, max_fuel, &r);
    if (st != BVM_OK) return st;
    out->tier_verdicts[t] = r.verdict;
    out->total_fuel_used += r.fuel_used;
    const int sev = verdict_severity(r.verdict);
    if (sev > eff_sev) {
      eff_sev = sev;
      eff = r.verdict;
      dec_tier = t;
    }
  }
  if (!any_set) eff = BVM_VERDICT_DENY;  // fail-closed if no policies loaded
  out->effective_verdict = eff;
  out->deciding_tier = dec_tier;
  return BVM_OK;
}

BVM_API int32_t bvm_hierarchy_verify_monotonic(const char* org_dsl, size_t org_len,
                                               const char* child_dsl, size_t child_len,
                                               bvm_diff_proof_t* out_proof) {
  if (out_proof == nullptr || (org_len > 0 && org_dsl == nullptr) ||
      (child_len > 0 && child_dsl == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  const int32_t st = bvm_prover_diff_dsl(org_dsl, org_len, child_dsl, child_len, out_proof);
  if (st != BVM_OK) return st;
  if (out_proof->widened_count > 0) return BVM_ERR_CONFLICT;
  return BVM_OK;
}

}  // extern "C"
