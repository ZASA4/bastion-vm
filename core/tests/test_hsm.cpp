#include "bvm_hsm.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {

void chk_hsm(bool cond, const char* msg, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[hsm]: %s\n", msg); ++fails; }
}

}  // namespace

int run_hsm_tests() {
  int fails = 0;
  uint8_t pin[32]{0x77, 0x88};
  bvm_hsm_session_t* sess = nullptr;
  chk_hsm(bvm_hsm_open(pin, &sess) == BVM_OK && sess != nullptr, "hsm open", fails);
  chk_hsm(bvm_hsm_default_vtable() != nullptr, "default vtable", fails);

  uint8_t sign_pk[32]{};
  chk_hsm(bvm_hsm_generate_key(sess, 10, BVM_HSM_USAGE_SIGN_ONLY, sign_pk) == BVM_OK, "gen sign key", fails);
  chk_hsm(bvm_hsm_generate_key(sess, 100, BVM_HSM_USAGE_WRAP_ONLY, nullptr) == BVM_OK, "gen kek v1", fails);
  chk_hsm(bvm_hsm_generate_key(sess, 200, BVM_HSM_USAGE_WRAP_ONLY, nullptr) == BVM_OK, "gen kek v2", fails);

  // Non-extractable signing + Ed25519 verification
  const uint8_t msg[] = "HSM-ATTESTED-WAL-HEADER";
  uint8_t sig[64]{};
  chk_hsm(bvm_hsm_sign(sess, 10, msg, sizeof(msg) - 1, sig) == BVM_OK, "hsm sign", fails);
  chk_hsm(bvm_ed25519_verify(msg, sizeof(msg) - 1, sign_pk, sig) == BVM_OK, "sig verifies", fails);

  // Strict key-usage separation: SIGN_ONLY refuses wrap_dek; WRAP_ONLY refuses sign
  uint8_t dek[32]{0xaa}, nonce[12]{0x01};
  bvm_hsm_wrapped_dek_t w{};
  chk_hsm(bvm_hsm_wrap_dek(sess, 10, dek, 32, nonce, &w) == BVM_ERR_AUTH_FAIL, "sign_only blocks wrap", fails);
  chk_hsm(bvm_hsm_sign(sess, 100, msg, sizeof(msg) - 1, sig) == BVM_ERR_AUTH_FAIL, "wrap_only blocks sign", fails);

  // Zero-downtime online KEK rotation re-wrapping 64 DEK envelopes
  for (uint32_t i = 0; i < 64u; ++i) {
    uint8_t d[32]{}, n1[12]{}, n2[12]{}, rec[32]{};
    std::memset(d, static_cast<int>(0x10 + i), 32);
    n1[0] = static_cast<uint8_t>(i);
    n2[0] = static_cast<uint8_t>(i); n2[1] = 0x99;
    bvm_hsm_wrapped_dek_t w1{}, w2{};
    size_t rlen = 0;
    chk_hsm(bvm_hsm_wrap_dek(sess, 100, d, 32, n1, &w1) == BVM_OK, "wrap v1", fails);
    chk_hsm(bvm_hsm_rewrap_dek(sess, &w1, 200, n2, &w2) == BVM_OK && w2.kek_id == 200u, "rewrap v1->v2", fails);
    chk_hsm(bvm_hsm_unwrap_dek(sess, &w2, rec, sizeof(rec), &rlen) == BVM_OK &&
            rlen == 32 && std::memcmp(rec, d, 32) == 0, "recovered exact dek", fails);
  }
  bvm_hsm_close(sess);
  return fails;
}
