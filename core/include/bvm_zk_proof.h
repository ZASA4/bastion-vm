#ifndef BVM_ZK_PROOF_H
#define BVM_ZK_PROOF_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_ZK_COMMIT_BYTES     32u
#define BVM_ZK_BITS             32u
#define BVM_ZK_SET_MAX_K        16u

typedef struct bvm_zk_commitment_s {
  uint8_t point[BVM_ZK_COMMIT_BYTES];
} bvm_zk_commitment_t;

/* Non-interactive Pedersen commitment + bit-decomposition Sigma OR-Proof
 * proving 0 <= value <= max_limit without revealing value or identity.
 * Includes commitment points A0||A1 enabling single-pass randomized Straus MSM verification. */
typedef struct bvm_zk_range_proof_s {
  bvm_zk_commitment_t value_commit;
  uint32_t max_limit;
  uint8_t bit_commits_lo[BVM_ZK_BITS][32];
  uint8_t bit_commits_hi[BVM_ZK_BITS][32];
  uint8_t a_lo[BVM_ZK_BITS][64];       /* A0(32) || A1(32) */
  uint8_t a_hi[BVM_ZK_BITS][64];       /* A0(32) || A1(32) */
  uint8_t sigma_lo[BVM_ZK_BITS][128];  /* e0(32) || e1(32) || s0(32) || s1(32) */
  uint8_t sigma_hi[BVM_ZK_BITS][128];  /* e0(32) || e1(32) || s0(32) || s1(32) */
} bvm_zk_range_proof_t;

/* Cramer-Damgard-Schoenmakers 1-of-K Schnorr OR-proof (K <= 16) proving a
 * committed secret key / role belongs to an authorized set without revealing which member. */
typedef struct bvm_zk_set_proof_s {
  uint32_t set_size;
  uint8_t e[BVM_ZK_SET_MAX_K][32];
  uint8_t s[BVM_ZK_SET_MAX_K][32];
} bvm_zk_set_proof_t;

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

/* Fast randomized simultaneous multi-scalar verification (< 2ms, Schwartz-Zippel 2^-128). */
BVM_API int32_t bvm_zk_verify_range(const bvm_zk_commitment_t* commit,
                                    uint32_t max_limit,
                                    const uint8_t* context, size_t context_len,
                                    const bvm_zk_range_proof_t* proof);

/* Prove knowledge of sk such that set_pks[secret_idx] = sk * B without revealing secret_idx. */
BVM_API int32_t bvm_zk_prove_set_member(const uint8_t* const* set_pks,
                                        uint32_t set_size,
                                        uint32_t secret_idx,
                                        const uint8_t secret_scalar[32],
                                        const uint8_t* context, size_t context_len,
                                        const uint8_t rng_seed[32],
                                        bvm_zk_set_proof_t* out_proof);

/* Verify 1-of-K ZK set-membership proof against authorized public keys set_pks[0..set_size-1]. */
BVM_API int32_t bvm_zk_verify_set_member(const uint8_t* const* set_pks,
                                         uint32_t set_size,
                                         const uint8_t* context, size_t context_len,
                                         const bvm_zk_set_proof_t* proof);

#ifdef __cplusplus
}
#endif

#endif /* BVM_ZK_PROOF_H */
