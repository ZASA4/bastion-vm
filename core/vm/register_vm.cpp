#include "bvm_vm.h"

#include <cstring>

namespace {

inline bool str_slice_eq(const bvm_program_t* prog, int64_t imm, const char* s) {
  const uint32_t off = static_cast<uint32_t>(static_cast<uint64_t>(imm) >> 32);
  const uint32_t n = static_cast<uint32_t>(static_cast<uint64_t>(imm) & 0xffffffffu);
  if (s == nullptr) return n == 0;
  const size_t slen = std::strlen(s);
  if (slen != n) return false;
  if (n == 0) return true;
  if (off + n > prog->str_used) return false;
  return std::memcmp(prog->str_pool + off, s, n) == 0;
}

inline bool str_slice_prefix(const bvm_program_t* prog, int64_t imm, const char* path) {
  const uint32_t off = static_cast<uint32_t>(static_cast<uint64_t>(imm) >> 32);
  const uint32_t n = static_cast<uint32_t>(static_cast<uint64_t>(imm) & 0xffffffffu);
  if (path == nullptr) return false;
  if (n == 0) return true;
  if (off + n > prog->str_used) return false;
  const size_t plen = std::strlen(path);
  if (plen < n) return false;
  if (std::memcmp(prog->str_pool + off, path, n) != 0) return false;
  // Require boundary so "/work" does not match "/workspace_evil".
  return plen == n || path[n] == '/' || prog->str_pool[off + n - 1] == '/';
}

inline bool valid_slice(const bvm_program_t* prog, int64_t imm) {
  const uint64_t u = static_cast<uint64_t>(imm);
  const uint64_t off = u >> 32;
  const uint64_t n = u & 0xffffffffu;
  return off + n <= prog->str_used;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_validate_program(const bvm_program_t* prog) {
  if (prog == nullptr) return BVM_ERR_INVALID_ARG;
  if (prog->magic != BVM_VM_MAGIC || prog->version != BVM_VM_VERSION) return BVM_ERR_BAD_BYTECODE;
  if (prog->code_len == 0 || prog->code_len > BVM_MAX_INSNS) return BVM_ERR_BAD_BYTECODE;
  if (prog->str_used > BVM_STR_POOL_BYTES) return BVM_ERR_BAD_BYTECODE;
  for (uint32_t i = 0; i < prog->code_len; ++i) {
    const bvm_insn_t& ins = prog->code[i];
    if (ins.op > BVM_OP_RET) return BVM_ERR_BAD_BYTECODE;
    if (ins.dst >= BVM_NUM_REGS || ins.a >= BVM_NUM_REGS || ins.b >= BVM_NUM_REGS) {
      return BVM_ERR_BAD_BYTECODE;
    }
    if (ins.op == BVM_OP_EQ_TOOL || ins.op == BVM_OP_EQ_ROLE || ins.op == BVM_OP_PATH_UNDER) {
      if (!valid_slice(prog, ins.imm)) return BVM_ERR_BAD_BYTECODE;
    }
    if (ins.op == BVM_OP_JMP || ins.op == BVM_OP_JZ) {
      if (ins.imm < 0 || static_cast<uint64_t>(ins.imm) >= prog->code_len) {
        return BVM_ERR_BAD_BYTECODE;
      }
    }
    if (ins.op == BVM_OP_RET) {
      const uint8_t v = static_cast<uint8_t>(ins.imm & 0xff);
      if (v > BVM_VERDICT_REQUIRE_APPROVAL) return BVM_ERR_BAD_BYTECODE;
    }
  }
  return BVM_OK;
}

BVM_API int32_t bvm_exec(const bvm_program_t* prog,
                         const bvm_request_ctx_t* ctx,
                         uint32_t max_fuel,
                         bvm_exec_result_t* out) {
  if (prog == nullptr || ctx == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  if (max_fuel == 0) return BVM_ERR_FUEL_EXHAUSTED;
  const int32_t vr = bvm_validate_program(prog);
  if (vr != BVM_OK) return vr;

  uint8_t regs[BVM_NUM_REGS]{};
  uint32_t pc = 0;
  uint32_t fuel = 0;

  while (pc < prog->code_len) {
    if (fuel >= max_fuel) {
      out->verdict = BVM_VERDICT_DENY;
      out->fuel_used = fuel;
      out->matched_rule = 0xffffffffu;
      return BVM_ERR_FUEL_EXHAUSTED;
    }
    ++fuel;
    const bvm_insn_t& ins = prog->code[pc];
    switch (ins.op) {
      case BVM_OP_NOP:
        ++pc;
        break;
      case BVM_OP_LOAD_BOOL:
        regs[ins.dst] = ins.imm != 0 ? 1u : 0u;
        ++pc;
        break;
      case BVM_OP_EQ_TOOL:
        regs[ins.dst] = str_slice_eq(prog, ins.imm, ctx->tool) ? 1u : 0u;
        ++pc;
        break;
      case BVM_OP_EQ_ROLE:
        regs[ins.dst] = str_slice_eq(prog, ins.imm, ctx->role) ? 1u : 0u;
        ++pc;
        break;
      case BVM_OP_AMT_LE:
      case BVM_OP_AMT_LT:
      case BVM_OP_AMT_GE:
      case BVM_OP_AMT_GT: {
        double thr = 0.0;
        std::memcpy(&thr, &ins.imm, sizeof(thr));
        bool ok = false;
        if (ins.op == BVM_OP_AMT_LE) ok = ctx->amount <= thr;
        else if (ins.op == BVM_OP_AMT_LT) ok = ctx->amount < thr;
        else if (ins.op == BVM_OP_AMT_GE) ok = ctx->amount >= thr;
        else ok = ctx->amount > thr;
        regs[ins.dst] = ok ? 1u : 0u;
        ++pc;
        break;
      }
      case BVM_OP_TAINT_LE:
        regs[ins.dst] = static_cast<int64_t>(ctx->taint_level) <= ins.imm ? 1u : 0u;
        ++pc;
        break;
      case BVM_OP_PATH_UNDER:
        regs[ins.dst] = str_slice_prefix(prog, ins.imm, ctx->path) ? 1u : 0u;
        ++pc;
        break;
      case BVM_OP_AND:
        regs[ins.dst] = (regs[ins.a] & regs[ins.b]) ? 1u : 0u;
        ++pc;
        break;
      case BVM_OP_OR:
        regs[ins.dst] = (regs[ins.a] | regs[ins.b]) ? 1u : 0u;
        ++pc;
        break;
      case BVM_OP_NOT:
        regs[ins.dst] = regs[ins.a] == 0 ? 1u : 0u;
        ++pc;
        break;
      case BVM_OP_JMP:
        pc = static_cast<uint32_t>(ins.imm);
        break;
      case BVM_OP_JZ:
        pc = (regs[ins.a] == 0) ? static_cast<uint32_t>(ins.imm) : (pc + 1u);
        break;
      case BVM_OP_RET:
        out->verdict = static_cast<uint8_t>(ins.imm & 0xff);
        out->fuel_used = fuel;
        out->matched_rule = static_cast<uint32_t>(static_cast<uint64_t>(ins.imm) >> 8);
        return BVM_OK;
      default:
        return BVM_ERR_BAD_BYTECODE;
    }
  }
  out->verdict = BVM_VERDICT_DENY;
  out->fuel_used = fuel;
  out->matched_rule = 0xffffffffu;
  return BVM_OK;
}

}  // extern "C"
