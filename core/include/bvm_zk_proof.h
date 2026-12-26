#ifndef BVM_ZK_PROOF_H
#define BVM_ZK_PROOF_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_ZK_COMMIT_BYTES     32u
#define BVM_ZK_BITS             32u
#define BVM_ZK_PROOF_BYTES      (2u * BVM_ZK_BITS * 96u)  /* 6144 bytes: 32 low bits + 32 diff bits */

typedef struct bvm_zk_commitment_s {
  uint8_t point[BVM_ZK_COMMIT_BYTES];
} bvm_zk_commitment_t;

/* Non-interactive Pedersen commitment + bit-decomposition Sigma OR-Proof
 * proving 0 <= value <= max_limit without revealing value or identity. */
typedef struct bvm_zk_range_proof_s {
  bvm_zk_commitment_t value_commit;
  uint32_t max_limit;
  uint8_t bit_commits_lo[BVM_ZK_BITS][32];
  uint8_t bit_commits_hi[BVM_ZK_BITS][32];
  uint8_t sigma_lo[BVM_ZK_BITS][128];  /* e0(32) || e1(32) || s0(32) || s1(32) */
  uint8_t sigma_hi[BVM_ZK_BITS][128];  /* e0(32) || e1(32) || s0(32) || s1(32) */
} bvm_zk_range_proof_t;

/* Compute C = value * G + blinding * H on Curve25519 (Ed25519 prime-order subgroup). */
BVM_API int32_t bvm_zk_commit(uint64_t value,
                              const uint8_t blinding[32],
                              bvm_zk_commitment_t* out_commit);

/* Prove 0 <= value <= max_limit bound to context bytes via SHA-512 Fiat-Shamir. */
BVM_API int32_t bvm_zk_prove_range(uint64_t value,
                                   uint32_t max_limit,
                                   const uint8_t blinding[32],
                                   const uint8_t* context, size_t context_len,
                                   const uint8_t rng_seed[32],
                                   bvm_zk_range_proof_t* out_proof);

/* Verify zero-knowledge range proof against commitment, max_limit, and context. */
BVM_API int32_t bvm_zk_verify_range(const bvm_zk_commitment_t* commit,
                                    uint32_t max_limit,
                                    const uint8_t* context, size_t context_len,
                                    const bvm_zk_range_proof_t* proof);

#ifdef __cplusplus
}
#endif

#endif /* BVM_ZK_PROOF_H */
