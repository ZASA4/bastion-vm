#include "bvm_quorum.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {

void check_q(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[quorum]: %s\n", name); ++fails; }
}

}  // namespace

int run_quorum_tests() {
  int fails = 0;
  uint8_t pks[6][32]{}, sks[6][64]{};
  for (int i = 0; i < 6; ++i) {
    uint8_t seed[32]{};
    seed[0] = static_cast<uint8_t>(0x30 + i);
    bvm_ed25519_keypair(seed, pks[i], sks[i]);
  }

  bvm_quorum_proposal_t prop{};
  const char* act = "wire_transfer:50000:acct_99";
  bvm_sha256(reinterpret_cast<const uint8_t*>(act), std::strlen(act), prop.action_sha256);
  prop.nonce = 42;
  prop.expiry_epoch = 2000;

  // 2-of-3 quorum
  bvm_quorum_policy_t pol23{};
  pol23.threshold_m = 2;
  pol23.signer_count_n = 3;
  for (int i = 0; i < 3; ++i) std::memcpy(pol23.signer_pks[i], pks[i], 32);

  bvm_quorum_sig_t s0{}, s1{}, s2{}, s_unauth{};
  bvm_quorum_sign(&prop, sks[0], &s0);
  bvm_quorum_sign(&prop, sks[1], &s1);
  bvm_quorum_sign(&prop, sks[2], &s2);
  bvm_quorum_sign(&prop, sks[5], &s_unauth);

  uint32_t valid = 0;
  bvm_quorum_sig_t pair_ok[2]{s0, s2};
  check_q(bvm_quorum_verify(&pol23, &prop, pair_ok, 2, 1500, &valid) == BVM_OK && valid == 2,
          "2-of-3 valid unlock", fails);

  // Duplicate signer replay fails
  bvm_quorum_sig_t dup[2]{s0, s0};
  check_q(bvm_quorum_verify(&pol23, &prop, dup, 2, 1500, &valid) == BVM_ERR_QUORUM_FAIL && valid == 1,
          "duplicate signer rejected", fails);

  // Unauthorized signer fails
  bvm_quorum_sig_t unauth[2]{s0, s_unauth};
  check_q(bvm_quorum_verify(&pol23, &prop, unauth, 2, 1500, &valid) == BVM_ERR_QUORUM_FAIL && valid == 1,
          "unauthorized signer rejected", fails);

  // Expired fails
  check_q(bvm_quorum_verify(&pol23, &prop, pair_ok, 2, 2001, &valid) == BVM_ERR_QUORUM_FAIL,
          "expired proposal rejected", fails);

  // Mutated action fails
  bvm_quorum_proposal_t mutated = prop;
  mutated.action_sha256[0] ^= 1;
  check_q(bvm_quorum_verify(&pol23, &mutated, pair_ok, 2, 1500, &valid) == BVM_ERR_QUORUM_FAIL,
          "mutated action rejected", fails);

  // 3-of-5 quorum
  bvm_quorum_policy_t pol35{};
  pol35.threshold_m = 3;
  pol35.signer_count_n = 5;
  for (int i = 0; i < 5; ++i) std::memcpy(pol35.signer_pks[i], pks[i], 32);
  bvm_quorum_sig_t s3{}, s4{};
  bvm_quorum_sign(&prop, sks[3], &s3);
  bvm_quorum_sign(&prop, sks[4], &s4);
  bvm_quorum_sig_t trio[3]{s1, s3, s4};
  check_q(bvm_quorum_verify(&pol35, &prop, trio, 3, 1500, &valid) == BVM_OK && valid == 3,
          "3-of-5 valid unlock", fails);
  check_q(bvm_quorum_verify(&pol35, &prop, trio, 2, 1500, &valid) == BVM_ERR_QUORUM_FAIL && valid == 2,
          "3-of-5 rejects 2 sigs", fails);
  return fails;
}
