#ifndef BVM_DST_H
#define BVM_DST_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_dst_report_s {
  uint32_t worlds_run;
  uint32_t worlds_passed;
  uint32_t election_safety_violations;
  uint32_t log_matching_violations;
  uint32_t crdt_convergence_violations;
  uint32_t split_brain_violations;
  uint32_t packets_dropped;
  uint32_t packets_reordered;
  uint32_t packets_duplicated;
  uint32_t wal_torn_recoveries;
} bvm_dst_report_t;

/* Execute deterministic chaos simulation across num_worlds seeded timelines. */
BVM_API int32_t bvm_dst_run_worlds(uint64_t base_seed, uint32_t num_worlds,
                                   bvm_dst_report_t* out_report);

#ifdef __cplusplus
}
#endif

#endif /* BVM_DST_H */
