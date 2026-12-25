#ifndef BVM_VM_H
#define BVM_VM_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_VM_MAGIC 0x42564D31u
#define BVM_VM_VERSION 1u
#define BVM_MAX_INSNS 512u
#define BVM_STR_POOL_BYTES 4096u
#define BVM_NUM_REGS 16u
#define BVM_DEFAULT_FUEL 256u

typedef enum bvm_verdict {
  BVM_VERDICT_ALLOW = 0,
  BVM_VERDICT_DENY = 1,
  BVM_VERDICT_REQUIRE_APPROVAL = 2
} bvm_verdict_t;

typedef enum bvm_op {
  BVM_OP_NOP = 0,
  BVM_OP_LOAD_BOOL = 1,
  BVM_OP_EQ_TOOL = 2,
  BVM_OP_EQ_ROLE = 3,
  BVM_OP_AMT_LE = 4,
  BVM_OP_AMT_LT = 5,
  BVM_OP_AMT_GE = 6,
  BVM_OP_AMT_GT = 7,
  BVM_OP_TAINT_LE = 8,
  BVM_OP_PATH_UNDER = 9,
  BVM_OP_AND = 10,
  BVM_OP_OR = 11,
  BVM_OP_NOT = 12,
  BVM_OP_JMP = 13,
  BVM_OP_JZ = 14,
  BVM_OP_RET = 15
} bvm_op_t;

typedef struct bvm_insn {
  uint8_t op;
  uint8_t dst;
  uint8_t a;
  uint8_t b;
  int64_t imm;
} bvm_insn_t;

typedef struct bvm_program {
  uint32_t magic;
  uint16_t version;
  uint16_t rule_count;
  uint32_t code_len;
  uint32_t str_used;
  bvm_insn_t code[BVM_MAX_INSNS];
  char str_pool[BVM_STR_POOL_BYTES];
} bvm_program_t;

typedef struct bvm_request_ctx {
  const char* tool;
  const char* role;
  const char* path;
  double amount;
  uint32_t taint_level;
} bvm_request_ctx_t;

typedef struct bvm_exec_result {
  uint8_t verdict;
  uint32_t fuel_used;
  uint32_t matched_rule;
} bvm_exec_result_t;

BVM_API int32_t bvm_compile(const char* dsl, size_t dsl_len, bvm_program_t* out);
BVM_API int32_t bvm_validate_program(const bvm_program_t* prog);
BVM_API int32_t bvm_exec(const bvm_program_t* prog,
                         const bvm_request_ctx_t* ctx,
                         uint32_t max_fuel,
                         bvm_exec_result_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_VM_H */
