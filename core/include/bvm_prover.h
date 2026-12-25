#ifndef BVM_PROVER_H
#define BVM_PROVER_H

#include "bvm_abi.h"
#include "bvm_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_diff_relation {
  BVM_DIFF_EQUIVALENT = 0,
  BVM_DIFF_MORE_RESTRICTIVE = 1,
  BVM_DIFF_WIDENS_SURFACE = 2,
  BVM_DIFF_INCOMPARABLE = 3
} bvm_diff_relation_t;

typedef struct bvm_counterexample {
  uint8_t present;
  uint8_t verdict_a;
  uint8_t verdict_b;
  uint8_t reserved;
  uint32_t taint_level;
  double amount;
  char tool[64];
  char role[64];
  char path[96];
} bvm_counterexample_t;

typedef struct bvm_proof_report {
  uint32_t rule_count;
  uint32_t conflict_count;
  uint32_t shadowed_count;
  uint32_t witnesses_checked;
  uint32_t first_conflict_a;
  uint32_t first_conflict_b;
  uint32_t first_shadowed;
  bvm_counterexample_t conflict_witness;
} bvm_proof_report_t;

typedef struct bvm_diff_proof {
  uint8_t relation;
  uint32_t witnesses_checked;
  uint32_t widened_count;
  uint32_t tightened_count;
  bvm_counterexample_t counterexample;
} bvm_diff_proof_t;

BVM_API int32_t bvm_prover_analyze_dsl(const char* dsl, size_t dsl_len,
                                       bvm_proof_report_t* out);

BVM_API int32_t bvm_prover_diff_dsl(const char* dsl_a, size_t len_a,
                                    const char* dsl_b, size_t len_b,
                                    bvm_diff_proof_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_PROVER_H */
