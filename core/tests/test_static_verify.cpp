#include "bvm_static_verify.h"
#include "bvm_jit.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void chk_sv(bool cond, const char* msg, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[static_verify]: %s\n", msg); ++fails; }
}

bool smt_parens_balanced(const char* s) {
  int depth = 0;
  for (size_t i = 0; s[i] != '\0'; ++i) {
    if (s[i] == ';') { while (s[i] != '\0' && s[i] != '\n') ++i; if (s[i] == '\0') break; continue; }
    if (s[i] == '(') ++depth;
    else if (s[i] == ')') { if (--depth < 0) return false; }
  }
  return depth == 0;
}

bvm_program_t make_valid_prog() {
  bvm_program_t p{};
  const char* dsl = "DENY when tool == \"shell\"\nALLOW when amount <= 500\n";
  bvm_compile(dsl, std::strlen(dsl), &p);
  return p;
}

}  // namespace

int run_static_verify_tests() {
  int fails = 0;

  // 1. 50 valid compiled policies pass static verifier with exact fuel bound
  for (int i = 0; i < 50; ++i) {
    char dsl[192]{};
    std::snprintf(dsl, sizeof(dsl),
                  "DENY when tool == \"shell\"\nALLOW when amount <= %d and taint_level <= %d\n",
                  100 + i * 10, i % 4);
    bvm_program_t prog{};
    chk_sv(bvm_compile(dsl, std::strlen(dsl), &prog) == BVM_OK, "compile valid", fails);
    bvm_static_verify_report_t rep{};
    chk_sv(bvm_verify_bytecode(&prog, &rep) == BVM_OK && rep.passed == 1u &&
           rep.exact_max_fuel_bound >= 1u && rep.exact_max_fuel_bound <= prog.code_len,
           "valid static verify pass", fails);
    bvm_jit_prog_t* jit = nullptr;
    chk_sv(bvm_jit_compile(&prog, &jit) == BVM_OK && jit != nullptr, "jit accepts verified", fails);
    bvm_jit_free(jit);
  }

  // 2. 50 hostile handcrafted bytecodes rejected BEFORE JIT allocates exec memory
  int rejected = 0;
  for (int i = 0; i < 50; ++i) {
    bvm_program_t bad = make_valid_prog();
    switch (i % 5) {
      case 0: // out-of-bounds jump
        bad.code[0].op = BVM_OP_JMP; bad.code[0].imm = static_cast<int64_t>(bad.code_len + 5 + i);
        break;
      case 1: // uninitialized register read
        bad.code[0].op = BVM_OP_AND; bad.code[0].dst = 0; bad.code[0].a = static_cast<uint8_t>((i % 15) + 1); bad.code[0].b = 0;
        break;
      case 2: // backward jump cycle (infinite loop)
        bad.code[0].op = BVM_OP_JMP; bad.code[0].imm = 0;
        break;
      case 3: // invalid opcode
        bad.code[0].op = static_cast<uint8_t>(200 + (i % 50));
        break;
      default: // missing RET / fallthrough
        bad.code[bad.code_len - 1].op = BVM_OP_NOP;
        break;
    }
    bvm_static_verify_report_t rep{};
    const int32_t vrc = bvm_verify_bytecode(&bad, &rep);
    bvm_jit_prog_t* jit = nullptr;
    const int32_t jrc = bvm_jit_compile(&bad, &jit);
    if (vrc != BVM_OK && rep.passed == 0u && jrc != BVM_OK && jit == nullptr) ++rejected;
    if (jit != nullptr) bvm_jit_free(jit);
  }
  chk_sv(rejected == 50, "50/50 hostile bytecodes rejected pre-JIT", fails);

  // 3. SMT-LIB2 exporter syntax & parenthesis balance check
  const bvm_program_t base = make_valid_prog();
  const char* cdsl = "DENY when tool == \"shell\"\nALLOW when amount <= 1000\n";
  bvm_program_t cand{};
  bvm_compile(cdsl, std::strlen(cdsl), &cand);
  char smt[4096]{};
  size_t smt_len = 0;
  chk_sv(bvm_export_smtlib2(&base, &cand, smt, sizeof(smt), &smt_len) == BVM_OK && smt_len > 64u,
         "smt2 export ok", fails);
  chk_sv(std::strstr(smt, "(set-logic QF_LIRA)") != nullptr &&
         std::strstr(smt, "(check-sat)") != nullptr &&
         smt_parens_balanced(smt), "smt2 balanced QF_LIRA", fails);
  return fails;
}
