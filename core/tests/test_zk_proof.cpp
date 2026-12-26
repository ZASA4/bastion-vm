#include "bvm_zk_proof.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {

void chk_zk(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[zk]: %s\n", name); ++fails; }
}

}  // namespace

int run_zk_proof_tests() {
  int fails = 0;
  const uint32_t max_limit = 1000u;
  const uint8_t ctx[] = "policy:abc123|tenant:bank-alpha|wire";
  const size_t ctx_len = sizeof(ctx) - 1u;
  const uint8_t r1[32]{0x11, 0x22, 0x33, 0x44};
  const uint8_t r2[32]{0x55, 0x66, 0x77, 0x88};
  const uint8_t seed[32]{0xaa, 0xbb, 0xcc, 0xdd};

  // Homomorphic blinding hides identical values
  bvm_zk_commitment_t c1{}, c2{};
  chk_zk(bvm_zk_commit(500, r1, &c1) == BVM_OK, "commit1", fails);
  chk_zk(bvm_zk_commit(500, r2, &c2) == BVM_OK, "commit2", fails);
  chk_zk(std::memcmp(c1.point, c2.point, 32) != 0, "blinding hides value", fails);

  // Boundary values {0, 1, 500, max_limit} pass 100%
  const uint64_t vals[] = {0, 1, 500, max_limit};
  for (uint64_t v : vals) {
    bvm_zk_commitment_t cv{};
    bvm_zk_range_proof_t pr{};
    chk_zk(bvm_zk_commit(v, r1, &cv) == BVM_OK, "commit v", fails);
    chk_zk(bvm_zk_prove_range(v, max_limit, r1, ctx, ctx_len, seed, &pr) == BVM_OK, "prove v", fails);
    chk_zk(bvm_zk_verify_range(&cv, max_limit, ctx, ctx_len, &pr) == BVM_OK, "verify v", fails);
    // Tampered context rejected
    const uint8_t bad_ctx[] = "policy:evil|tenant:bank-alpha|wire";
    chk_zk(bvm_zk_verify_range(&cv, max_limit, bad_ctx, sizeof(bad_ctx) - 1u, &pr) == BVM_ERR_AUTH_FAIL, "bad ctx", fails);
    // Tampered proof rejected
    pr.sigma_lo[5][0] ^= 1u;
    chk_zk(bvm_zk_verify_range(&cv, max_limit, ctx, ctx_len, &pr) == BVM_ERR_AUTH_FAIL, "tamper sigma", fails);
    pr.sigma_lo[5][0] ^= 1u;
    // Wrong max_limit rejected
    chk_zk(bvm_zk_verify_range(&cv, max_limit - 1u, ctx, ctx_len, &pr) == BVM_ERR_AUTH_FAIL, "wrong limit", fails);
  }

  // amount = max_limit + 1 cannot create a valid proof
  bvm_zk_range_proof_t bad_pr{};
  chk_zk(bvm_zk_prove_range(max_limit + 1ULL, max_limit, r1, ctx, ctx_len, seed, &bad_pr) == BVM_ERR_INVALID_ARG,
         "reject over-limit", fails);

  // Cramer-Damgard-Schoenmakers 1-of-8 ZK Set-Membership Proof
  uint8_t member_sk[8][32]{}, member_pk[8][32]{}, rogue_sk[32]{0xee};
  const uint8_t* pk_ptrs[8]{};
  for (int i = 0; i < 8; ++i) {
    uint8_t ed_sd[32]{}, ed_sk[64]{};
    ed_sd[0] = static_cast<uint8_t>(0x40 + i);
    bvm_ed25519_keypair(ed_sd, member_pk[i], ed_sk);
    uint8_t az[64]{};
    bvm_sha512(ed_sd, 32, az);
    az[0] &= 248u; az[31] &= 127u; az[31] |= 64u;
    std::memcpy(member_sk[i], az, 32);
    pk_ptrs[i] = member_pk[i];
  }
  bvm_zk_set_proof_t sp{};
  chk_zk(bvm_zk_prove_set_member(pk_ptrs, 8, 5, member_sk[5], ctx, ctx_len, seed, &sp) == BVM_OK,
         "set member prove", fails);
  chk_zk(bvm_zk_verify_set_member(pk_ptrs, 8, ctx, ctx_len, &sp) == BVM_OK,
         "set member verify ok", fails);
  sp.s[3][0] ^= 0x01u;
  chk_zk(bvm_zk_verify_set_member(pk_ptrs, 8, ctx, ctx_len, &sp) == BVM_ERR_AUTH_FAIL,
         "set member 1-bit tamper rejected", fails);
  chk_zk(bvm_zk_prove_set_member(pk_ptrs, 8, 2, rogue_sk, ctx, ctx_len, seed, &sp) == BVM_OK &&
         bvm_zk_verify_set_member(pk_ptrs, 8, ctx, ctx_len, &sp) == BVM_ERR_AUTH_FAIL,
         "non-member forgery rejected", fails);
  return fails;
}
