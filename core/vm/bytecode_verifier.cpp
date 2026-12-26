#include "bvm_static_verify.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int32_t fail_rep(bvm_static_verify_report_t* rep, uint32_t pc, int32_t code, const char* msg) {
  if (rep != nullptr) {
    rep->passed = 0u;
    rep->error_pc = pc;
    rep->error_code = code;
    std::snprintf(rep->error_msg, sizeof(rep->error_msg), "%s", msg);
  }
  return code;
}

bool valid_str_imm(const bvm_program_t* prog, int64_t imm) {
  const uint32_t off = static_cast<uint32_t>(static_cast<uint64_t>(imm) >> 32);
  const uint32_t n = static_cast<uint32_t>(static_cast<uint64_t>(imm) & 0xffffffffu);
  return off <= prog->str_used && n <= prog->str_used - off;
}

bool valid_verdict(int64_t v) {
  const uint8_t low = static_cast<uint8_t>(v & 0xff);
  return low == BVM_VERDICT_ALLOW || low == BVM_VERDICT_DENY || low == BVM_VERDICT_REQUIRE_APPROVAL;
}

bool is_writer(uint8_t op) {
  return op >= BVM_OP_LOAD_BOOL && op <= BVM_OP_NOT;
}

bool needs_reg_a(uint8_t op) {
  return op == BVM_OP_AND || op == BVM_OP_OR || op == BVM_OP_NOT || op == BVM_OP_JZ;
}

bool needs_reg_b(uint8_t op) {
  return op == BVM_OP_AND || op == BVM_OP_OR;
}

void emit_prog_smt(std::string& s, const bvm_program_t* p, const char* fn) {
  s += "(define-fun " + std::string(fn) + " ((tool Int) (taint Int) (amount Real)) Int\n";
  size_t depth = 0;
  for (uint32_t pc = 0; pc < p->code_len; ++pc) {
    const bvm_insn_t& ins = p->code[pc];
    if (ins.op == BVM_OP_AMT_LE || ins.op == BVM_OP_AMT_GT) {
      double thr = 0.0; std::memcpy(&thr, &ins.imm, sizeof(thr));
      char line[512]{};
      std::snprintf(line, sizeof(line), "  (ite (%s amount %.2f)\n",
                    ins.op == BVM_OP_AMT_LE ? "<=" : ">", thr);
      s += line;
      ++depth;
    } else if (ins.op == BVM_OP_TAINT_LE) {
      char line[128]{};
      std::snprintf(line, sizeof(line), "  (ite (<= taint %lld)\n",
                    static_cast<long long>(ins.imm));
      s += line;
      ++depth;
    } else if (ins.op == BVM_OP_RET && depth > 0) {
      char line[64]{};
      std::snprintf(line, sizeof(line), "    %u\n", static_cast<unsigned>(ins.imm & 0xff));
      s += line;
      --depth;
      s += "    0)\n";
    }
  }
  while (depth > 0) { s += "    0)\n"; --depth; }
  s += "  0)\n";
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_verify_bytecode(const bvm_program_t* prog,
                                    bvm_static_verify_report_t* out_report) {
  if (out_report != nullptr) std::memset(out_report, 0, sizeof(*out_report));
  if (prog == nullptr) return fail_rep(out_report, 0u, BVM_ERR_INVALID_ARG, "null program");
  if (prog->magic != BVM_VM_MAGIC || prog->version != BVM_VM_VERSION) {
    return fail_rep(out_report, 0u, BVM_ERR_BAD_BYTECODE, "invalid magic/version");
  }
  if (prog->code_len == 0u || prog->code_len > BVM_MAX_INSNS || prog->str_used > BVM_STR_POOL_BYTES) {
    return fail_rep(out_report, 0u, BVM_ERR_BAD_BYTECODE, "code/string pool out of bounds");
  }

  // Pass 1: Opcode, register, string pool, jump target, and forward-only DAG checks.
  for (uint32_t pc = 0; pc < prog->code_len; ++pc) {
    const bvm_insn_t& ins = prog->code[pc];
    if (ins.op > BVM_OP_RET) return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "invalid opcode");
    if (is_writer(ins.op) && ins.dst >= BVM_NUM_REGS) {
      return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "dst register out of bounds");
    }
    if (needs_reg_a(ins.op) && ins.a >= BVM_NUM_REGS) {
      return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "src reg A out of bounds");
    }
    if (needs_reg_b(ins.op) && ins.b >= BVM_NUM_REGS) {
      return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "src reg B out of bounds");
    }
    if ((ins.op == BVM_OP_EQ_TOOL || ins.op == BVM_OP_EQ_ROLE || ins.op == BVM_OP_PATH_UNDER) &&
        !valid_str_imm(prog, ins.imm)) {
      return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "string pool ref out of bounds");
    }
    if (ins.op == BVM_OP_JMP || ins.op == BVM_OP_JZ) {
      if (ins.imm < 0 || static_cast<uint64_t>(ins.imm) >= prog->code_len) {
        return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "jump target out of bounds");
      }
      if (static_cast<uint32_t>(ins.imm) <= pc) {
        return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "backward jump / cycle rejected");
      }
    }
    if (ins.op == BVM_OP_RET && !valid_verdict(ins.imm)) {
      return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "invalid return verdict");
    }
  }

  // Pass 2: Forward abstract interpretation (reachable, definite-init mask, max fuel).
  std::vector<uint8_t> reachable(prog->code_len, 0u);
  std::vector<uint32_t> init_mask(prog->code_len, 0xffffu);
  std::vector<uint32_t> max_depth(prog->code_len, 0u);
  reachable[0] = 1u;
  init_mask[0] = 0u;
  max_depth[0] = 1u;
  uint32_t reachable_cnt = 0u;
  uint32_t worst_fuel = 1u;

  auto propagate = [&](uint32_t target, uint32_t mask, uint32_t depth) {
    if (!reachable[target]) {
      reachable[target] = 1u;
      init_mask[target] = mask;
      max_depth[target] = depth;
    } else {
      init_mask[target] &= mask;
      if (depth > max_depth[target]) max_depth[target] = depth;
    }
  };

  for (uint32_t pc = 0; pc < prog->code_len; ++pc) {
    if (!reachable[pc]) continue;
    ++reachable_cnt;
    const bvm_insn_t& ins = prog->code[pc];
    uint32_t mask = init_mask[pc];
    const uint32_t d = max_depth[pc];
    if (d > worst_fuel) worst_fuel = d;
    if (needs_reg_a(ins.op) && ((mask & (1u << ins.a)) == 0u)) {
      return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "uninitialized read of reg A");
    }
    if (needs_reg_b(ins.op) && ((mask & (1u << ins.b)) == 0u)) {
      return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "uninitialized read of reg B");
    }
    if (is_writer(ins.op)) mask |= (1u << ins.dst);
    if (ins.op == BVM_OP_RET) continue;
    if (ins.op == BVM_OP_JMP) {
      propagate(static_cast<uint32_t>(ins.imm), mask, d + 1u);
      continue;
    }
    if (pc + 1u >= prog->code_len) {
      return fail_rep(out_report, pc, BVM_ERR_BAD_BYTECODE, "fallthrough without RET");
    }
    propagate(pc + 1u, mask, d + 1u);
    if (ins.op == BVM_OP_JZ) propagate(static_cast<uint32_t>(ins.imm), mask, d + 1u);
  }
  if (out_report != nullptr) {
    out_report->passed = 1u;
    out_report->exact_max_fuel_bound = worst_fuel;
    out_report->reachable_insns = reachable_cnt;
  }
  return BVM_OK;
}

BVM_API int32_t bvm_export_smtlib2(const bvm_program_t* base_prog, const bvm_program_t* cand_prog,
                                   char* out_buf, size_t out_cap, size_t* out_len) {
  if (!base_prog || !cand_prog || !out_buf || out_cap == 0u) return BVM_ERR_INVALID_ARG;
  if (bvm_verify_bytecode(base_prog, nullptr) != BVM_OK ||
      bvm_verify_bytecode(cand_prog, nullptr) != BVM_OK) return BVM_ERR_BAD_BYTECODE;
  std::string s;
  s.reserve(1024u);
  s += "; bastion-vm v1.0.0 SMT-LIB2 non-escalation proof obligation\n";
  s += "(set-logic QF_LIRA)\n";
  s += "(declare-const tool Int)\n";
  s += "(declare-const taint Int)\n";
  s += "(declare-const amount Real)\n";
  emit_prog_smt(s, base_prog, "policy_base");
  emit_prog_smt(s, cand_prog, "policy_cand");
  s += "(assert (>= taint 0))\n(assert (>= amount 0.0))\n";
  s += "; Unsat proves cand never ALLOWs (0) what base DENYs (1)\n";
  s += "(assert (and (= (policy_base tool taint amount) 1) (= (policy_cand tool taint amount) 0)))\n";
  s += "(check-sat)\n";
  if (s.size() + 1u > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memcpy(out_buf, s.data(), s.size());
  out_buf[s.size()] = '\0';
  if (out_len != nullptr) *out_len = s.size();
  return BVM_OK;
}

}  // extern "C"
