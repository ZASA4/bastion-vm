#include "bvm_vault.h"
#include "bvm_crypto.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

void check_vt(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[vault]: %s\n", name); ++fails; }
}

}  // namespace

int run_vault_tests() {
  int fails = 0;
  check_vt(bvm_pii_luhn_valid("4532015112830366", 16) == 1, "luhn valid visa", fails);
  check_vt(bvm_pii_luhn_valid("4532015112830367", 16) == 0, "luhn invalid reject", fails);
  check_vt(bvm_pii_iban_valid("DE89370400440532013000", 22) == 1, "iban valid DE", fails);
  check_vt(bvm_pii_iban_valid("DE89370400440532013001", 22) == 0, "iban invalid reject", fails);

  uint8_t mk[32]{}; mk[0] = 0x5a;
  bvm_vault_t* va = bvm_vault_create(mk, "sess-alpha");
  bvm_vault_t* vb = bvm_vault_create(mk, "sess-beta");

  const std::string secret_msg =
    "key=sk-proj1234567890abcdef email=alice@acme.org card=4532015112830366 "
    "iban=DE89370400440532013000 ssn=123-45-6789 ip=10.20.30.40 phone=+1-555-867-5309";
  char red[1024]{}, rest[1024]{}, cross[1024]{};
  size_t red_len = 0, rest_len = 0, cross_len = 0;
  uint32_t cnt = 0;
  check_vt(bvm_vault_redact(va, secret_msg.data(), secret_msg.size(),
                            red, sizeof(red), &red_len, &cnt) == BVM_OK,
           "vault redact ok", fails);
  std::string red_s(red, red_len);
  check_vt(cnt >= 7, "all 7 pii types detected", fails);
  check_vt(red_s.find("sk-proj1234567890abcdef") == std::string::npos, "no api key leak", fails);
  check_vt(red_s.find("alice@acme.org") == std::string::npos, "no email leak", fails);
  check_vt(red_s.find("4532015112830366") == std::string::npos, "no card leak", fails);
  check_vt(red_s.find("DE89370400440532013000") == std::string::npos, "no iban leak", fails);
  check_vt(red_s.find("123-45-6789") == std::string::npos, "no ssn leak", fails);

  // Restore exact original
  check_vt(bvm_vault_restore(va, red, red_len, rest, sizeof(rest), &rest_len) == BVM_OK,
           "vault restore ok", fails);
  check_vt(std::string(rest, rest_len) == secret_msg, "exact restore match", fails);

  // Cross-session isolation: vault B cannot restore vault A's tokens
  check_vt(bvm_vault_restore(vb, red, red_len, cross, sizeof(cross), &cross_len) == BVM_OK,
           "cross restore runs", fails);
  check_vt(std::string(cross, cross_len) == red_s, "cross session leaves tokens opaque", fails);

  // 1,000 ReDoS stress payloads in linear time
  const std::string redos = std::string(500, 'a') + "@" + std::string(500, 'b');
  bvm_pii_span_t sp[16]{};
  uint32_t sc = 0;
  auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < 1000; ++i) {
    bvm_pii_scan(redos.data(), redos.size(), sp, 16, &sc);
  }
  auto t1 = std::chrono::steady_clock::now();
  const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
  const double max_ms = 1500.0;
#elif defined(__has_feature)
  #if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
  const double max_ms = 1500.0;
  #else
  const double max_ms = 50.0;
  #endif
#else
  const double max_ms = 50.0;
#endif
  check_vt(ms < max_ms, "1000 ReDoS payloads linear-time", fails);

  bvm_vault_destroy(va);
  bvm_vault_destroy(vb);
  return fails;
}
