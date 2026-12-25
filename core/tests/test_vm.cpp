#include "bvm_vm.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void check_v(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[vm]: %s\n", name); ++fails; }
}

void test_enterprise_policies(int& fails) {
  const char* dsl =
    "# Enterprise AI Guardrail\n"
    "DENY when tool == \"shell\" and taint_level <= 3 and not role in [\"secops\"]\n"
    "REQUIRE_APPROVAL when tool == \"wire\" and amount > 1000\n"
    "ALLOW when tool == \"read_file\" and path_under \"/workspace\" and taint_level <= INTERNAL\n"
    "ALLOW when tool == \"wire\" and role in [\"finance\", \"admin\"] and amount <= 1000\n"
    "ALLOW when tool == \"search\" and role != \"guest\"\n";
  bvm_program_t prog{};
  check_v(bvm_compile(dsl, std::strlen(dsl), &prog) == BVM_OK, "compile enterprise policy", fails);
  check_v(prog.rule_count == 5, "rule_count == 5", fails);

  bvm_exec_result_t res{};
  bvm_request_ctx_t c1{"shell", "dev", "/workspace/a", 0.0, 0};
  check_v(bvm_exec(&prog, &c1, 256, &res) == BVM_OK && res.verdict == BVM_VERDICT_DENY,
          "shell dev denied", fails);
  bvm_request_ctx_t c2{"wire", "finance", "", 5000.0, 0};
  check_v(bvm_exec(&prog, &c2, 256, &res) == BVM_OK && res.verdict == BVM_VERDICT_REQUIRE_APPROVAL,
          "wire > 1000 requires approval", fails);
  bvm_request_ctx_t c3{"read_file", "dev", "/workspace/src/main.cpp", 0.0, 1};
  check_v(bvm_exec(&prog, &c3, 256, &res) == BVM_OK && res.verdict == BVM_VERDICT_ALLOW,
          "read_file workspace allowed", fails);
  bvm_request_ctx_t c4{"read_file", "dev", "/workspace_evil/secret", 0.0, 0};
  check_v(bvm_exec(&prog, &c4, 256, &res) == BVM_OK && res.verdict == BVM_VERDICT_DENY,
          "prefix boundary enforced", fails);
  bvm_request_ctx_t c5{"read_file", "dev", "/workspace/a", 0.0, 3};
  check_v(bvm_exec(&prog, &c5, 256, &res) == BVM_OK && res.verdict == BVM_VERDICT_DENY,
          "secret taint denied", fails);

  // Compile 20 varied policies & run 1000 evaluation vectors
  for (int p = 0; p < 20; ++p) {
    std::string pd = "DENY when tool == \"drop\" and amount >= " + std::to_string(p * 10) +
                     "\nALLOW when tool == \"ok\" and role in [\"r" + std::to_string(p % 4) +
                     "\", \"admin\"] and amount <= " + std::to_string(100 + p * 5) + "\n";
    bvm_program_t pr{};
    check_v(bvm_compile(pd.data(), pd.size(), &pr) == BVM_OK, "compile policy batch", fails);
    for (int v = 0; v < 50; ++v) {
      bvm_request_ctx_t rc{(v % 2 == 0) ? "ok" : "drop", "admin", "/w", static_cast<double>(v * 4), 0};
      bvm_exec_result_t er{};
      int32_t st = bvm_exec(&pr, &rc, 256, &er);
      check_v(st == BVM_OK, "batch exec ok", fails);
      if (v % 2 == 0 && v * 4 <= 100 + p * 5) check_v(er.verdict == BVM_VERDICT_ALLOW, "batch allow", fails);
      if (v % 2 == 1 && v * 4 >= p * 10) check_v(er.verdict == BVM_VERDICT_DENY, "batch deny", fails);
    }
  }
}

void test_fuel_and_fuzz(int& fails) {
  // Cyclic bytecode must terminate deterministically with BVM_ERR_FUEL_EXHAUSTED
  bvm_program_t cyc{};
  cyc.magic = BVM_VM_MAGIC;
  cyc.version = BVM_VM_VERSION;
  cyc.code_len = 2;
  cyc.code[0] = bvm_insn_t{BVM_OP_NOP, 0, 0, 0, 0};
  cyc.code[1] = bvm_insn_t{BVM_OP_JMP, 0, 0, 0, 0};
  bvm_request_ctx_t ctx{"t", "r", "/", 0.0, 0};
  bvm_exec_result_t res{};
  check_v(bvm_exec(&cyc, &ctx, 50, &res) == BVM_ERR_FUEL_EXHAUSTED && res.fuel_used == 50,
          "cyclic bytecode fuel exhausted", fails);

  // 100 malformed bytecode inputs
  uint32_t state = 0x13579bdfu;
  auto next_u = [&]() { state = state * 1664525u + 1013904223u; return state; };
  for (int i = 0; i < 100; ++i) {
    bvm_program_t bad{};
    bad.magic = (i % 5 == 0) ? 0xdeadbeefu : BVM_VM_MAGIC;
    bad.version = BVM_VM_VERSION;
    bad.code_len = (i % 7 == 0) ? (BVM_MAX_INSNS + 5u) : (1u + (next_u() % 8u));
    bad.str_used = (i % 9 == 0) ? (BVM_STR_POOL_BYTES + 1u) : 4u;
    const uint32_t lim = bad.code_len > BVM_MAX_INSNS ? BVM_MAX_INSNS : bad.code_len;
    for (uint32_t k = 0; k < lim; ++k) {
      bad.code[k].op = static_cast<uint8_t>(next_u() % 24u);
      bad.code[k].dst = static_cast<uint8_t>(next_u() % 24u);
      bad.code[k].a = static_cast<uint8_t>(next_u() % 24u);
      bad.code[k].b = static_cast<uint8_t>(next_u() % 24u);
      bad.code[k].imm = static_cast<int64_t>(next_u() % 32u);
    }
    int32_t st = bvm_exec(&bad, &ctx, 32, &res);
    check_v(st == BVM_OK || st == BVM_ERR_BAD_BYTECODE || st == BVM_ERR_FUEL_EXHAUSTED,
            "fuzz safe termination", fails);
  }
}

}  // namespace

int run_vm_tests() {
  int fails = 0;
  test_enterprise_policies(fails);
  test_fuel_and_fuzz(fails);
  return fails;
}
