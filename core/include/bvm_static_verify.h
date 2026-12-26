#ifndef BVM_STATIC_VERIFY_H
#define BVM_STATIC_VERIFY_H

#include "bvm_abi.h"
#include "bvm_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_static_verify_report_s {
  uint8_t passed;
  uint32_t exact_max_fuel_bound;
  uint32_t reachable_insns;
  uint32_t error_pc;
  int32_t error_code;
  char error_msg[96];
} bvm_static_verify_report_t;

/* eBPF-grade static abstract-interpretation verifier executed BEFORE JIT emission.
 * Proves: valid opcodes/operands, acyclic DAG termination with exact worst-case
 * fuel upper bound, no uninitialized register reads, in-bounds jumps, and valid
 * verdict return on every reachable execution path. */
BVM_API int32_t bvm_verify_bytecode(const bvm_program_t* prog,
                                    bvm_static_verify_report_t* out_report);

/* Emit standards-compliant (set-logic QF_LIRA) SMT-LIB2 encoding two policies
 * and a (check-sat) non-escalation query for external Z3 / cvc5 verification. */
BVM_API int32_t bvm_export_smtlib2(const bvm_program_t* base_prog,
                                   const bvm_program_t* cand_prog,
                                   char* out_buf, size_t out_cap,
                                   size_t* out_len);

#ifdef __cplusplus
}
#endif

#endif /* BVM_STATIC_VERIFY_H */
