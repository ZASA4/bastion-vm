#include "bvm_decimal.h"
#include "bvm_jit.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void chk_jv(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[jit_vm]: %s\n", name); ++fails; }
}

uint32_t xorshift(uint32_t& s) {
  s ^= s << 13; s ^= s >> 17; s ^= s << 5; return s;
}

}  // namespace

int run_jit_vm_tests() {
  int fails = 0;

  // 1. Exact 128-bit Fixed-Point Decimal: 0.1 + 0.2 == 0.3 (zero float drift)
  bvm_decimal_t d1{}, d2{}, d3{}, sum{}, fee{};
  chk_jv(bvm_dec_parse("0.1", 3, &d1) == BVM_OK, "parse 0.1", fails);
  chk_jv(bvm_dec_parse("0.2", 3, &d2) == BVM_OK, "parse 0.2", fails);
  chk_jv(bvm_dec_parse("0.3", 3, &d3) == BVM_OK, "parse 0.3", fails);
  chk_jv(bvm_dec_add(&d1, &d2, &sum) == BVM_OK, "add 0.1+0.2", fails);
  chk_jv(bvm_dec_cmp(&sum, &d3) == 0, "0.1+0.2 == 0.3 exact", fails);

  char fbuf[64]{}; size_t flen = 0;
  chk_jv(bvm_dec_format(&sum, fbuf, sizeof(fbuf), &flen) == BVM_OK, "format sum", fails);
  chk_jv(std::strcmp(fbuf, "0.300000") == 0, "format 0.300000", fails);

  bvm_decimal_t principal{};
  chk_jv(bvm_dec_parse("10000.00", 8, &principal) == BVM_OK, "parse 10000", fails);
  chk_jv(bvm_dec_mul_bps(&principal, 250, &fee) == BVM_OK, "mul 250 bps", fails);
  bvm_decimal_t exp_fee{};
  bvm_dec_parse("250.00", 6, &exp_fee);
  chk_jv(bvm_dec_cmp(&fee, &exp_fee) == 0, "2.5% fee exact", fails);

  // Overflow rejection
  bvm_decimal_t huge{};
  chk_jv(bvm_dec_parse("99999999999999999999999999999999999999", 38, &huge) == BVM_ERR_INVALID_ARG,
         "overflow parse rejected", fails);

  // 2. Native JIT vs Register VM Interpreter: 2,000 random & adversarial tests
  const char* dsl =
      "DENY when tool == \"shell\" and amount > 100\n"
      "REQUIRE_APPROVAL when tool == \"wire\" and amount > 500\n"
      "DENY when taint_level <= 0 and tool == \"evil\"\n"
      "ALLOW when role in [\"admin\"] and path_under \"/workspace\"\n"
      "ALLOW when amount <= 50 and taint_level <= 2\n";
  bvm_program_t prog{};
  chk_jv(bvm_compile(dsl, std::strlen(dsl), &prog) == BVM_OK, "compile dsl", fails);
  bvm_jit_prog_t* jit = nullptr;
  chk_jv(bvm_jit_compile(&prog, &jit) == BVM_OK && jit != nullptr, "jit compile", fails);
#if defined(__aarch64__)
  chk_jv(bvm_jit_is_native(jit) == 1, "arm64 native jit active", fails);
#endif

  const char* tools[] = {"shell", "wire", "read", "http", "sql"};
  const char* roles[] = {"admin", "agent", "guest", "auditor"};
  const char* paths[] = {"/workspace/a.txt", "/workspace_evil/b", "/etc/passwd", "/tmp/x"};
  const double amts[] = {0.0, 25.0, 50.0, 50.01, 100.0, 100.01, 500.0, 500.01, 99999.0};
  uint32_t rng = 0x13579bdfu;
  for (int i = 0; i < 2000; ++i) {
    bvm_request_ctx_t ctx{};
    ctx.tool = tools[xorshift(rng) % 5u];
    ctx.role = roles[xorshift(rng) % 4u];
    ctx.path = paths[xorshift(rng) % 4u];
    ctx.amount = amts[xorshift(rng) % 9u];
    ctx.taint_level = xorshift(rng) % 5u;
    const uint32_t fuel = (i % 50 == 0) ? (1u + (xorshift(rng) % 6u)) : BVM_DEFAULT_FUEL;
    bvm_exec_result_t r_vm{}, r_jit{};
    const int32_t s_vm = bvm_exec(&prog, &ctx, fuel, &r_vm);
    const int32_t s_jit = bvm_jit_exec(jit, &ctx, fuel, &r_jit);
    chk_jv(s_vm == s_jit, "jit status == vm status", fails);
    chk_jv(r_vm.verdict == r_jit.verdict, "jit verdict == vm verdict", fails);
    chk_jv(r_vm.matched_rule == r_jit.matched_rule, "jit matched == vm matched", fails);
    chk_jv(r_vm.fuel_used == r_jit.fuel_used, "jit fuel == vm fuel", fails);
  }
  bvm_jit_free(jit);
  return fails;
}
