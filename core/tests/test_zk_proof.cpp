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
  return fails;
}
