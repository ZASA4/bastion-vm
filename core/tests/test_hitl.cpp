#include "bvm_hitl.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <vector>

namespace {

void chk_hl(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[hitl]: %s\n", name); ++fails; }
}

}  // namespace

int run_hitl_tests() {
  int fails = 0;
  bvm_hitl_queue_t* q = bvm_hitl_create(2);
  uint8_t pk[3][32]{}, sk[3][64]{};
  for (int i = 0; i < 3; ++i) {
    uint8_t sd[32]{}; sd[0] = static_cast<uint8_t>(0x30 + i);
    bvm_ed25519_keypair(sd, pk[i], sk[i]);
  }
  // Approver 0 requires Hybrid Ed25519 + ML-DSA-65!
  std::vector<uint8_t> pq_pk(BVM_MLDSA65_PK_BYTES), pq_sk(BVM_MLDSA65_SK_BYTES);
  const uint8_t pq_sd[32]{0x41};
  bvm_mldsa65_keygen_derand(pq_sd, pq_pk.data(), pq_sk.data());
  bvm_hitl_add_approver(q, "ciso", pk[0], pq_pk.data());
  bvm_hitl_add_approver(q, "cfo", pk[1], nullptr);
  bvm_hitl_add_approver(q, "sre", pk[2], nullptr);

  const uint8_t ah[32]{0xaa, 0xbb, 0xcc};
  chk_hl(bvm_hitl_submit(q, 101, ah, 2000) == BVM_OK, "submit 101", fails);
  chk_hl(bvm_hitl_state(q, 101) == BVM_HITL_PENDING, "state pending", fails);
  chk_hl(bvm_hitl_consume(q, 101, 1000) == BVM_ERR_QUORUM_FAIL, "cannot consume pending", fails);

  uint8_t s0[64]{}, s1[64]{};
  std::vector<uint8_t> pq_s0(BVM_MLDSA65_SIG_BYTES);
  bvm_ed25519_sign(ah, 32, sk[0], s0);
  bvm_mldsa65_sign(ah, 32, pq_sk.data(), pq_s0.data());
  bvm_ed25519_sign(ah, 32, sk[1], s1);

  // Hybrid approver without PQ sig rejected
  chk_hl(bvm_hitl_approve(q, 101, "ciso", s0, nullptr, 1000) == BVM_ERR_AUTH_FAIL, "missing pq sig rejected", fails);
  // Valid Hybrid approval #1
  chk_hl(bvm_hitl_approve(q, 101, "ciso", s0, pq_s0.data(), 1000) == BVM_OK, "ciso approved", fails);
  // Duplicate signer rejected
  chk_hl(bvm_hitl_approve(q, 101, "ciso", s0, pq_s0.data(), 1001) == BVM_ERR_REPLAY_CONFLICT, "dup signer rejected", fails);
  chk_hl(bvm_hitl_approval_count(q, 101) == 1u, "count 1", fails);
  // Approval #2 reaches 2-of-3 quorum
  chk_hl(bvm_hitl_approve(q, 101, "cfo", s1, nullptr, 1002) == BVM_OK, "cfo approved", fails);
  chk_hl(bvm_hitl_state(q, 101) == BVM_HITL_APPROVED, "state approved", fails);
  // Consume once -> EXECUTED; replay consume rejected
  chk_hl(bvm_hitl_consume(q, 101, 1003) == BVM_OK, "consume ok", fails);
  chk_hl(bvm_hitl_state(q, 101) == BVM_HITL_EXECUTED, "state executed", fails);
  chk_hl(bvm_hitl_consume(q, 101, 1004) == BVM_ERR_REPLAY_CONFLICT, "replay consume rejected", fails);

  // Expiry test
  chk_hl(bvm_hitl_submit(q, 102, ah, 1500) == BVM_OK, "submit 102", fails);
  chk_hl(bvm_hitl_approve(q, 102, "cfo", s1, nullptr, 1600) == BVM_ERR_TIMEOUT, "expired vote rejected", fails);
  chk_hl(bvm_hitl_state(q, 102) == BVM_HITL_EXPIRED, "state expired", fails);

  bvm_hitl_destroy(q);
  return fails;
}
