#ifndef BVM_TEST_FUZZ_PART5_HPP
#define BVM_TEST_FUZZ_PART5_HPP

#include "bastion_vm.h"
#include "pii/pii_simd_scan.hpp"
#include "tests/test_fuzz_helpers.hpp"

#include <cstring>

namespace bvm_fuzz {

inline int fuzz_jit_vs_vm_150000(Rng& rng, int& passed) {
  int fails = 0;
  const char* dsl =
      "DENY when tool == \"shell\"\n"
      "DENY when tool == \"email\"\n"
      "ALLOW when tool == \"read\" and amount <= 500\n"
      "REQUIRE_APPROVAL when tool == \"transfer\" and amount > 100\n"
      "ALLOW when tool == \"transfer\" and amount <= 100\n";
  bvm_program_t prog{};
  bvm_jit_prog_t* jit = nullptr;
  if (bvm_compile(dsl, std::strlen(dsl), &prog) != BVM_OK ||
      bvm_jit_compile(&prog, &jit) != BVM_OK) {
    return 1;
  }
  static const char* const kTools[] = {"shell", "read", "transfer", "email"};
  for (int i = 0; i < 150000; ++i) {
    const char* tool = kTools[rng.next() & 3u];
    const double amt = static_cast<double>(rng.next() % 1000u);
    const uint32_t taint = static_cast<uint32_t>(rng.next() & 3u);
    bvm_request_ctx_t ctx{tool, "agent", "/ws", amt, taint};
    bvm_exec_result_t jr{}, vr{};
    if (bvm_jit_exec(jit, &ctx, 256, &jr) == BVM_OK &&
        bvm_exec(&prog, &ctx, 256, &vr) == BVM_OK &&
        jr.verdict == vr.verdict) {
      ++passed;
    } else {
      ++fails;
    }
  }
  bvm_jit_free(jit);
  return fails;
}

inline int fuzz_hw_vs_scalar_120000(Rng& rng, int& passed) {
  int fails = 0;
  static const char pool[] = "abcdef0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ@+-._ ";
  constexpr size_t plen = sizeof(pool) - 1u;
  char sbuf[96]{};
  uint8_t key[32]{0x42}, iv[12]{0x13}, pt[64]{}, ct1[64]{}, ct2[64]{}, t1[16]{}, t2[16]{};
  for (int i = 0; i < 120000; ++i) {
    if (i < 2000) {
      const size_t n = static_cast<size_t>(rng.next() % 64u);
      iv[0] = static_cast<uint8_t>(i & 0xff);
      iv[1] = static_cast<uint8_t>((i >> 8) & 0xff);
      for (size_t j = 0; j < n; ++j) pt[j] = static_cast<uint8_t>(rng.next() & 0xffu);
      bvm_aes256_gcm_encrypt(key, iv, nullptr, 0, pt, n, ct1, t1);
      bvm_aes256_gcm_encrypt_scalar(key, iv, nullptr, 0, pt, n, ct2, t2);
      if ((n == 0 || std::memcmp(ct1, ct2, n) == 0) && std::memcmp(t1, t2, 16) == 0) ++passed;
      else ++fails;
    } else {
      const size_t n = 8u + static_cast<size_t>(rng.next() % 80u);
      for (size_t j = 0; j < n; ++j) sbuf[j] = pool[rng.next() % plen];
      const size_t a = bvm_pii_simd::find_trigger(sbuf, 0, n);
      const size_t b = bvm_pii_simd::find_trigger_scalar(sbuf, 0, n);
      if (a == b) ++passed;
      else ++fails;
    }
  }
  return fails;
}

inline int fuzz_bvm2_decimal_120000(Rng& rng, int& passed) {
  int fails = 0;
  bvm_decimal_t d01{}, d02{}, d03{}, sum{};
  bvm_dec_parse("0.1", 3, &d01);
  bvm_dec_parse("0.2", 3, &d02);
  bvm_dec_parse("0.3", 3, &d03);
  for (int i = 0; i < 120000; ++i) {
    if ((i & 7) == 0) {
      if (bvm_dec_add(&d01, &d02, &sum) == BVM_OK && bvm_dec_cmp(&sum, &d03) == 0) ++passed;
      else ++fails;
    } else {
      bvm_decimal_t a{}, b{}, s{}, back{};
      bvm_dec_from_i64(static_cast<int64_t>(rng.next() % 100000u), &a);
      bvm_dec_from_i64(static_cast<int64_t>(rng.next() % 100000u), &b);
      if (bvm_dec_add(&a, &b, &s) == BVM_OK && bvm_dec_sub(&s, &b, &back) == BVM_OK &&
          bvm_dec_cmp(&back, &a) == 0) ++passed;
      else ++fails;
    }
  }
  return fails;
}

}  // namespace bvm_fuzz

#endif  // BVM_TEST_FUZZ_PART5_HPP
