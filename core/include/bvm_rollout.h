#ifndef BVM_ROLLOUT_H
#define BVM_ROLLOUT_H

#include "bvm_abi.h"
#include "bvm_bundle.h"
#include "bvm_ledger.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_rollout_state {
  BVM_ROLLOUT_IDLE        = 0,
  BVM_ROLLOUT_CANARY      = 1,
  BVM_ROLLOUT_PROMOTED    = 2,
  BVM_ROLLOUT_ROLLED_BACK = 3
} bvm_rollout_state_t;

typedef struct bvm_rollout_cfg {
  uint32_t min_samples;
  double max_deny_rate_delta;
  double max_p99_us;
  uint8_t trusted_pk[32];
} bvm_rollout_cfg_t;

typedef struct bvm_rollout_stats_s {
  uint32_t state;
  uint32_t canary_pct;
  uint64_t stable_total;
  uint64_t stable_denied;
  uint64_t canary_total;
  uint64_t canary_denied;
  double canary_p99_us;
  uint32_t rollback_count;
  uint64_t stable_version;
  uint64_t canary_version;
} bvm_rollout_stats_t;

typedef struct bvm_rollout bvm_rollout_t;

BVM_API bvm_rollout_t* bvm_rollout_create(const bvm_policy_bundle_t* stable_bundle,
                                          const bvm_rollout_cfg_t* cfg);
BVM_API void bvm_rollout_destroy(bvm_rollout_t* r);

BVM_API int32_t bvm_rollout_start_canary(bvm_rollout_t* r,
                                         const bvm_policy_bundle_t* candidate_bundle,
                                         uint32_t initial_pct);
BVM_API int32_t bvm_rollout_set_pct(bvm_rollout_t* r, uint32_t pct);
BVM_API int32_t bvm_rollout_promote(bvm_rollout_t* r);
BVM_API int32_t bvm_rollout_rollback(bvm_rollout_t* r, bvm_ledger_t* ledger);

BVM_API int32_t bvm_rollout_eval(bvm_rollout_t* r,
                                 const char* tenant_id,
                                 const char* request_id,
                                 const bvm_request_ctx_t* ctx,
                                 uint32_t max_fuel,
                                 double observed_latency_us,
                                 bvm_ledger_t* ledger,
                                 bvm_exec_result_t* out_res,
                                 int* out_used_canary);

BVM_API int32_t bvm_rollout_stats(const bvm_rollout_t* r, bvm_rollout_stats_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_ROLLOUT_H */
