#ifndef BVM_HIERARCHY_H
#define BVM_HIERARCHY_H

#include "bvm_abi.h"
#include "bvm_prover.h"
#include "bvm_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_policy_tier {
  BVM_POLICY_TIER_ORG_ROOT = 0,
  BVM_POLICY_TIER_DEPT = 1,
  BVM_POLICY_TIER_AGENT = 2
} bvm_policy_tier_t;

typedef struct bvm_hierarchy {
  uint8_t has_tier[3];
  bvm_program_t tiers[3];
} bvm_hierarchy_t;

typedef struct bvm_hierarchy_result {
  uint8_t effective_verdict;
  uint8_t tier_verdicts[3];
  uint8_t deciding_tier;
  uint32_t total_fuel_used;
} bvm_hierarchy_result_t;

BVM_API void bvm_hierarchy_init(bvm_hierarchy_t* h);

BVM_API int32_t bvm_hierarchy_set_tier(bvm_hierarchy_t* h,
                                       uint8_t tier,
                                       const bvm_program_t* prog);

BVM_API int32_t bvm_hierarchy_eval(const bvm_hierarchy_t* h,
                                   const bvm_request_ctx_t* ctx,
                                   uint32_t max_fuel,
                                   bvm_hierarchy_result_t* out);

BVM_API int32_t bvm_hierarchy_verify_monotonic(const char* org_dsl, size_t org_len,
                                               const char* child_dsl, size_t child_len,
                                               bvm_diff_proof_t* out_proof);

#ifdef __cplusplus
}
#endif

#endif /* BVM_HIERARCHY_H */
