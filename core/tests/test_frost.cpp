#include "bvm_frost.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {

void chk_fr(bool cond, const char* msg, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[frost]: %s\n", msg); ++fails; }
}

void run_subset(const bvm_frost_keypkg_t pkgs[5], const uint8_t subset[3],
                const uint8_t* msg, size_t msg_len, uint8_t tag, int& fails) {
  bvm_frost_nonce_secret_t ns[3]{};
  bvm_frost_nonce_commit_t nc[3]{};
  for (int i = 0; i < 3; ++i) {
    uint8_t rseed[32]{};
    rseed[0] = tag; rseed[1] = subset[i]; rseed[2] = 0x5A;
    chk_fr(bvm_frost_commit(&pkgs[subset[i] - 1], rseed, &ns[i], &nc[i]) == BVM_OK, "commit", fails);
  }
  bvm_frost_sig_share_t ss[3]{};
  for (int i = 0; i < 3; ++i) {
    chk_fr(bvm_frost_sign_share(&pkgs[subset[i] - 1], &ns[i], nc, 3, msg, msg_len, &ss[i]) == BVM_OK,
           "sign share", fails);
    chk_fr(bvm_frost_verify_sig_share(&pkgs[0], &ss[i], nc, 3, msg, msg_len) == BVM_OK,
           "verify share", fails);
  }
  uint8_t sig[64]{}, blamed = 99;
  chk_fr(bvm_frost_aggregate(&pkgs[0], nc, ss, 3, msg, msg_len, sig, &blamed) == BVM_OK,
         "aggregate ok", fails);
  chk_fr(blamed == 0u, "no blame", fails);
  chk_fr(bvm_ed25519_verify(msg, msg_len, pkgs[0].group_pk, sig) == BVM_OK,
         "rfc8032 ed25519 verify pass", fails);

  // Tampered partial signature share must be caught & blamed to exact participant id
  bvm_frost_sig_share_t bad_ss[3] = {ss[0], ss[1], ss[2]};
  bad_ss[1].z[0] ^= 0x01u;
  uint8_t bad_sig[64]{};
  blamed = 0u;
  chk_fr(bvm_frost_aggregate(&pkgs[0], nc, bad_ss, 3, msg, msg_len, bad_sig, &blamed) == BVM_ERR_AUTH_FAIL &&
         blamed == subset[1], "corrupted share blamed to exact participant", fails);
}

}  // namespace

int run_frost_tests() {
  int fails = 0;
  constexpr uint8_t kT = 3, kN = 5;
  bvm_frost_vss_commit_t commits[kN]{};
  bvm_frost_share_t dealt[kN][kN]{};
  for (uint8_t i = 0; i < kN; ++i) {
    uint8_t seed[32]{};
    seed[0] = static_cast<uint8_t>(0xA0 + i);
    seed[1] = 0x33;
    chk_fr(bvm_frost_dkg_deal(static_cast<uint8_t>(i + 1), kT, kN, seed, &commits[i], dealt[i]) == BVM_OK,
           "dkg deal", fails);
  }
  // Transpose shares and verify cheating dealer detection
  bvm_frost_share_t bad_share = dealt[2][1];
  bad_share.scalar[0] ^= 0x01u;
  chk_fr(bvm_frost_dkg_verify_share(&bad_share, &commits[2]) == BVM_ERR_AUTH_FAIL,
         "cheating dealer share caught", fails);

  bvm_frost_keypkg_t pkgs[kN]{};
  for (uint8_t j = 0; j < kN; ++j) {
    bvm_frost_share_t mine[kN]{};
    for (uint8_t i = 0; i < kN; ++i) mine[i] = dealt[i][j];
    chk_fr(bvm_frost_dkg_finalize(static_cast<uint8_t>(j + 1), kT, kN, mine, commits, &pkgs[j]) == BVM_OK,
           "dkg finalize", fails);
    chk_fr(std::memcmp(pkgs[j].group_pk, pkgs[0].group_pk, 32) == 0, "group pk agrees", fails);
  }

  const char* msg_s = "BASTION-FROST-THRESHOLD-POLICY-BUNDLE-V1";
  const uint8_t* msg = reinterpret_cast<const uint8_t*>(msg_s);
  const size_t mlen = std::strlen(msg_s);
  const uint8_t s1[3] = {1, 2, 3};
  const uint8_t s2[3] = {1, 3, 5};
  const uint8_t s3[3] = {2, 4, 5};
  run_subset(pkgs, s1, msg, mlen, 1, fails);
  run_subset(pkgs, s2, msg, mlen, 2, fails);
  run_subset(pkgs, s3, msg, mlen, 3, fails);
  return fails;
}
