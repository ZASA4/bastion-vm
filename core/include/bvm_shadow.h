#ifndef BVM_SHADOW_H
#define BVM_SHADOW_H

#include "bvm_abi.h"
#include "bvm_ledger.h"
#include "bvm_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_shadow_stats {
  uint64_t total_evals;
  uint64_t agreed;
  uint64_t would_block;
  uint64_t would_allow;
  uint64_t would_require_approval;
} bvm_shadow_stats_t;

typedef struct bvm_shadow_eval_out {
  uint8_t enforce_verdict;
  uint8_t shadow_verdict;
  uint8_t diverged;
  uint8_t reserved;
  uint32_t enforce_fuel;
  uint32_t shadow_fuel;
} bvm_shadow_eval_out_t;

typedef struct bvm_shadow_engine bvm_shadow_engine_t;

BVM_API bvm_shadow_engine_t* bvm_shadow_create(const bvm_program_t* enforce_prog,
                                               const bvm_program_t* shadow_prog);
BVM_API void bvm_shadow_destroy(bvm_shadow_engine_t* eng);

BVM_API int32_t bvm_shadow_eval(bvm_shadow_engine_t* eng,
                                const bvm_request_ctx_t* ctx,
                                uint32_t max_fuel,
                                bvm_shadow_eval_out_t* out);

BVM_API int32_t bvm_shadow_get_stats(const bvm_shadow_engine_t* eng,
                                     bvm_shadow_stats_t* out);

BVM_API int32_t bvm_shadow_replay_ledger(const bvm_ledger_t* ledger,
                                         const bvm_program_t* candidate_prog,
                                         uint32_t max_fuel,
                                         bvm_shadow_stats_t* out_stats);

#ifdef __cplusplus
}
#endif

#endif /* BVM_SHADOW_H */
