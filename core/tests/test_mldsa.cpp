#include "bvm_mldsa.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

void chk_ml(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[mldsa]: %s\n", name); ++fails; }
}

}  // namespace

int run_mldsa_tests() {
  int fails = 0;
  std::vector<uint8_t> pk(BVM_MLDSA65_PK_BYTES), sk(BVM_MLDSA65_SK_BYTES), sig(BVM_MLDSA65_SIG_BYTES);
  std::vector<uint8_t> hpk(BVM_HYBRID_SIG_PK_BYTES), hsk(BVM_HYBRID_SIG_SK_BYTES), hsig(BVM_HYBRID_SIG_BYTES);

  for (int i = 0; i < 32; ++i) {
    uint8_t seed[32]{}, ed_seed[32]{}, rnd[32]{};
    uint8_t msg[37]{};
    for (int j = 0; j < 32; ++j) {
      seed[j] = static_cast<uint8_t>((i * 13 + j * 7 + 1) & 0xffu);
      ed_seed[j] = static_cast<uint8_t>((i * 17 + j * 5 + 3) & 0xffu);
      rnd[j] = static_cast<uint8_t>((i * 19 + j * 3 + 9) & 0xffu);
    }
    for (size_t j = 0; j < sizeof(msg); ++j) msg[j] = static_cast<uint8_t>((i + j * 11) & 0xffu);

    // Pure ML-DSA-65
    chk_ml(bvm_mldsa65_keygen_derand(seed, pk.data(), sk.data()) == BVM_OK, "keygen", fails);
    chk_ml(bvm_mldsa65_sign_derand(msg, sizeof(msg), sk.data(), rnd, sig.data()) == BVM_OK, "sign", fails);
    chk_ml(bvm_mldsa65_verify(msg, sizeof(msg), pk.data(), sig.data()) == BVM_OK, "verify ok", fails);

    // 1-bit mutation in message
    msg[i % sizeof(msg)] ^= 1u;
    chk_ml(bvm_mldsa65_verify(msg, sizeof(msg), pk.data(), sig.data()) == BVM_ERR_AUTH_FAIL, "msg tamper", fails);
    msg[i % sizeof(msg)] ^= 1u;

    // 1-bit mutation in pubkey
    pk[(i * 41) % BVM_MLDSA65_PK_BYTES] ^= 1u;
    chk_ml(bvm_mldsa65_verify(msg, sizeof(msg), pk.data(), sig.data()) == BVM_ERR_AUTH_FAIL, "pk tamper", fails);
    pk[(i * 41) % BVM_MLDSA65_PK_BYTES] ^= 1u;

    // 1-bit mutation in signature
    sig[(i * 73) % BVM_MLDSA65_SIG_BYTES] ^= 1u;
    chk_ml(bvm_mldsa65_verify(msg, sizeof(msg), pk.data(), sig.data()) == BVM_ERR_AUTH_FAIL, "sig tamper", fails);

    // Hybrid Ed25519 + ML-DSA-65
    chk_ml(bvm_hybrid_sig_keygen_derand(ed_seed, seed, hpk.data(), hsk.data()) == BVM_OK, "hybrid keygen", fails);
    chk_ml(bvm_hybrid_sig_sign(msg, sizeof(msg), hsk.data(), hsig.data()) == BVM_OK, "hybrid sign", fails);
    chk_ml(bvm_hybrid_sig_verify(msg, sizeof(msg), hpk.data(), hsig.data()) == BVM_OK, "hybrid verify ok", fails);

    // Tamper Ed25519 half
    hsig[i % 64] ^= 1u;
    chk_ml(bvm_hybrid_sig_verify(msg, sizeof(msg), hpk.data(), hsig.data()) == BVM_ERR_AUTH_FAIL, "hybrid ed tamper", fails);
    hsig[i % 64] ^= 1u;

    // Tamper ML-DSA-65 half
    hsig[64 + ((i * 59) % BVM_MLDSA65_SIG_BYTES)] ^= 1u;
    chk_ml(bvm_hybrid_sig_verify(msg, sizeof(msg), hpk.data(), hsig.data()) == BVM_ERR_AUTH_FAIL, "hybrid pq tamper", fails);
  }
  return fails;
}
