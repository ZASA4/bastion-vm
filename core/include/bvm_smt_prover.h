#ifndef BVM_SMT_PROVER_H
#define BVM_SMT_PROVER_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_SMT_MAX_RULES 32u
#define BVM_SMT_WILDCARD  0xffffffffu

enum bvm_smt_mode {
  BVM_SMT_DENY_OVERRIDES = 0,
  BVM_SMT_FIRST_MATCH    = 1
};

enum bvm_smt_verdict {
  BVM_SMT_DENY             = 0,
  BVM_SMT_ALLOW            = 1,
  BVM_SMT_REQUIRE_APPROVAL = 2
};

typedef struct bvm_smt_rule {
  uint32_t tool_id;
  uint32_t role_mask;
  uint32_t taint_mask;
  uint8_t verdict;
  uint8_t lo_inclusive;
  uint8_t hi_inclusive;
  uint8_t reserved;
  double amount_lo;
  double amount_hi;
} bvm_smt_rule_t;

typedef struct bvm_smt_policy {
  uint8_t mode;
  uint8_t default_verdict;
  uint16_t reserved;
  uint32_t rule_count;
  bvm_smt_rule_t rules[BVM_SMT_MAX_RULES];
} bvm_smt_policy_t;

typedef struct bvm_smt_witness {
  uint8_t present;
  uint8_t verdict_a;
  uint8_t verdict_b;
  uint8_t reserved;
  uint32_t tool_id;
  uint32_t role_bit;
  uint32_t taint_bit;
  double amount;
} bvm_smt_witness_t;

typedef struct bvm_smt_equiv_report {
  uint8_t equivalent;
  uint8_t reserved[7];
  uint64_t cells_checked;
  bvm_smt_witness_t witness;
} bvm_smt_equiv_report_t;

typedef struct bvm_smt_min_report {
  uint32_t original_count;
  uint32_t redundant_count;
  uint8_t is_redundant[BVM_SMT_MAX_RULES];
} bvm_smt_min_report_t;

BVM_API uint8_t bvm_smt_eval_point(const bvm_smt_policy_t* p, uint32_t tool_id,
                                   uint32_t role_bit, double amount, uint32_t taint_bit);

BVM_API int32_t bvm_smt_check_equiv(const bvm_smt_policy_t* a,
                                    const bvm_smt_policy_t* b,
                                    bvm_smt_equiv_report_t* out_report);

BVM_API int32_t bvm_smt_find_redundant(const bvm_smt_policy_t* p,
                                       bvm_smt_min_report_t* out_report);

BVM_API int32_t bvm_smt_check_non_escalation(const bvm_smt_policy_t* org,
                                             const bvm_smt_policy_t* dept,
                                             const bvm_smt_policy_t* agent,
                                             bvm_smt_equiv_report_t* out_report);

#ifdef __cplusplus
}
#endif

#endif /* BVM_SMT_PROVER_H */
