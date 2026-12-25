#include "bvm_vm.h"

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct Compiler {
  const char* s = nullptr;
  size_t len = 0;
  size_t pos = 0;
  bvm_program_t* prog = nullptr;
  uint8_t next_reg = 1;
  uint32_t cur_rule = 0;

  void skip_ws() {
    while (pos < len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r')) ++pos;
  }

  bool match_kw(const char* kw) {
    skip_ws();
    const size_t klen = std::strlen(kw);
    if (pos + klen > len) return false;
    if (std::memcmp(s + pos, kw, klen) != 0) return false;
    if (pos + klen < len && (std::isalnum(static_cast<unsigned char>(s[pos + klen])) || s[pos + klen] == '_')) {
      return false;
    }
    pos += klen;
    return true;
  }

  bool match_sym(const char* sym) {
    skip_ws();
    const size_t slen = std::strlen(sym);
    if (pos + slen > len || std::memcmp(s + pos, sym, slen) != 0) return false;
    pos += slen;
    return true;
  }

  bool read_string(std::string& out) {
    skip_ws();
    if (pos >= len || s[pos] != '"') return false;
    ++pos;
    out.clear();
    while (pos < len && s[pos] != '"') {
      if (s[pos] == '\\' && pos + 1 < len) { ++pos; }
      out.push_back(s[pos++]);
    }
    if (pos >= len || s[pos] != '"') return false;
    ++pos;
    return true;
  }

  bool read_number(double& out) {
    skip_ws();
    const char* start = s + pos;
    char* end = nullptr;
    out = std::strtod(start, &end);
    if (end == start) return false;
    pos = static_cast<size_t>(end - s);
    return true;
  }

  bool intern(const std::string& str, int64_t& imm) {
    if (str.size() > 65535 || prog->str_used + str.size() > BVM_STR_POOL_BYTES) return false;
    const uint32_t off = prog->str_used;
    if (!str.empty()) std::memcpy(prog->str_pool + off, str.data(), str.size());
    prog->str_used += static_cast<uint32_t>(str.size());
    imm = static_cast<int64_t>((static_cast<uint64_t>(off) << 32) | static_cast<uint64_t>(str.size()));
    return true;
  }

  bool emit(uint8_t op, uint8_t dst, uint8_t a, uint8_t b, int64_t imm) {
    if (prog->code_len >= BVM_MAX_INSNS) return false;
    prog->code[prog->code_len++] = bvm_insn_t{op, dst, a, b, imm};
    return true;
  }

  bool alloc_reg(uint8_t& r) {
    if (next_reg >= BVM_NUM_REGS) return false;
    r = next_reg++;
    return true;
  }

  bool parse_taint_val(int64_t& out) {
    if (match_kw("PUBLIC")) { out = 0; return true; }
    if (match_kw("INTERNAL")) { out = 1; return true; }
    if (match_kw("CONFIDENTIAL")) { out = 2; return true; }
    if (match_kw("SECRET")) { out = 3; return true; }
    double d = 0.0;
    if (!read_number(d) || d < 0.0) return false;
    out = static_cast<int64_t>(d);
    return true;
  }

  bool parse_primary(uint8_t& out_r) {
    skip_ws();
    if (match_sym("(")) {
      if (!parse_or(out_r)) return false;
      return match_sym(")");
    }
    if (match_kw("not")) {
      uint8_t inner = 0;
      if (!parse_primary(inner)) return false;
      if (!alloc_reg(out_r)) return false;
      return emit(BVM_OP_NOT, out_r, inner, 0, 0);
    }
    if (match_kw("true")) {
      return alloc_reg(out_r) && emit(BVM_OP_LOAD_BOOL, out_r, 0, 0, 1);
    }
    if (match_kw("false")) {
      return alloc_reg(out_r) && emit(BVM_OP_LOAD_BOOL, out_r, 0, 0, 0);
    }
    if (match_kw("tool")) {
      const bool neg = match_sym("!=");
      if (!neg && !match_sym("==")) return false;
      std::string val; int64_t imm = 0;
      if (!read_string(val) || !intern(val, imm) || !alloc_reg(out_r)) return false;
      if (!emit(BVM_OP_EQ_TOOL, out_r, 0, 0, imm)) return false;
      if (neg) return emit(BVM_OP_NOT, out_r, out_r, 0, 0);
      return true;
    }
    if (match_kw("role")) {
      if (match_kw("in")) {
        if (!match_sym("[") || !alloc_reg(out_r)) return false;
        if (!emit(BVM_OP_LOAD_BOOL, out_r, 0, 0, 0)) return false;
        bool first = true;
        while (true) {
          skip_ws();
          if (match_sym("]")) break;
          if (!first && !match_sym(",")) return false;
          first = false;
          std::string rv; int64_t imm = 0; uint8_t tmp = 0;
          if (!read_string(rv) || !intern(rv, imm) || !alloc_reg(tmp)) return false;
          if (!emit(BVM_OP_EQ_ROLE, tmp, 0, 0, imm) || !emit(BVM_OP_OR, out_r, out_r, tmp, 0)) return false;
          next_reg = tmp;  // reuse temp register
        }
        return true;
      }
      const bool neg = match_sym("!=");
      if (!neg && !match_sym("==")) return false;
      std::string val; int64_t imm = 0;
      if (!read_string(val) || !intern(val, imm) || !alloc_reg(out_r)) return false;
      if (!emit(BVM_OP_EQ_ROLE, out_r, 0, 0, imm)) return false;
      return neg ? emit(BVM_OP_NOT, out_r, out_r, 0, 0) : true;
    }
    if (match_kw("amount")) {
      uint8_t op = BVM_OP_AMT_LE;
      if (match_sym("<=")) op = BVM_OP_AMT_LE;
      else if (match_sym(">=")) op = BVM_OP_AMT_GE;
      else if (match_sym("<")) op = BVM_OP_AMT_LT;
      else if (match_sym(">")) op = BVM_OP_AMT_GT;
      else return false;
      double val = 0.0;
      if (!read_number(val) || !alloc_reg(out_r)) return false;
      int64_t bits = 0;
      std::memcpy(&bits, &val, sizeof(bits));
      return emit(op, out_r, 0, 0, bits);
    }
    if (match_kw("taint_level")) {
      if (!match_sym("<=")) return false;
      int64_t tv = 0;
      if (!parse_taint_val(tv) || !alloc_reg(out_r)) return false;
      return emit(BVM_OP_TAINT_LE, out_r, 0, 0, tv);
    }
    if (match_kw("path_under")) {
      std::string val; int64_t imm = 0;
      if (!read_string(val) || !intern(val, imm) || !alloc_reg(out_r)) return false;
      return emit(BVM_OP_PATH_UNDER, out_r, 0, 0, imm);
    }
    return false;
  }

  bool parse_and(uint8_t& out_r) {
    if (!parse_primary(out_r)) return false;
    while (match_kw("and")) {
      uint8_t rhs = 0;
      if (!parse_primary(rhs)) return false;
      if (!emit(BVM_OP_AND, out_r, out_r, rhs, 0)) return false;
      next_reg = static_cast<uint8_t>(out_r + 1);
    }
    return true;
  }

  bool parse_or(uint8_t& out_r) {
    if (!parse_and(out_r)) return false;
    while (match_kw("or")) {
      uint8_t rhs = 0;
      if (!parse_and(rhs)) return false;
      if (!emit(BVM_OP_OR, out_r, out_r, rhs, 0)) return false;
      next_reg = static_cast<uint8_t>(out_r + 1);
    }
    return true;
  }

  bool compile() {
    while (pos < len) {
      skip_ws();
      if (pos >= len) break;
      if (s[pos] == '\n') { ++pos; continue; }
      if (s[pos] == '#') {
        while (pos < len && s[pos] != '\n') ++pos;
        continue;
      }
      uint8_t verdict = BVM_VERDICT_DENY;
      if (match_kw("ALLOW")) verdict = BVM_VERDICT_ALLOW;
      else if (match_kw("DENY")) verdict = BVM_VERDICT_DENY;
      else if (match_kw("REQUIRE_APPROVAL")) verdict = BVM_VERDICT_REQUIRE_APPROVAL;
      else return false;
      if (!match_kw("when")) return false;
      next_reg = 1;
      uint8_t res_r = 0;
      if (!parse_or(res_r)) return false;
      skip_ws();
      if (pos < len && s[pos] != '\n' && s[pos] != '#') return false;
      const uint32_t jz_idx = prog->code_len;
      if (!emit(BVM_OP_JZ, 0, res_r, 0, 0)) return false;
      const int64_t ret_imm = (static_cast<int64_t>(cur_rule) << 8) | verdict;
      if (!emit(BVM_OP_RET, 0, 0, 0, ret_imm)) return false;
      prog->code[jz_idx].imm = static_cast<int64_t>(prog->code_len);
      ++cur_rule;
      prog->rule_count = static_cast<uint16_t>(cur_rule);
    }
    // Fail-closed default verdict at end of program.
    const int64_t def_imm = (static_cast<int64_t>(0xffffffffu) << 8) | BVM_VERDICT_DENY;
    return emit(BVM_OP_RET, 0, 0, 0, def_imm);
  }
};

}  // namespace

extern "C" {

BVM_API int32_t bvm_compile(const char* dsl, size_t dsl_len, bvm_program_t* out) {
  if (out == nullptr || (dsl_len > 0 && dsl == nullptr)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  out->magic = BVM_VM_MAGIC;
  out->version = BVM_VM_VERSION;
  Compiler c;
  c.s = dsl;
  c.len = dsl_len;
  c.prog = out;
  if (!c.compile()) return BVM_ERR_BAD_BYTECODE;
  return bvm_validate_program(out);
}

}  // extern "C"
