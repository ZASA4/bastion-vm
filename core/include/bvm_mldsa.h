#ifndef BVM_MLDSA_H
#define BVM_MLDSA_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* FIPS 204 ML-DSA-65 (Dilithium3) parameters:
 * k=6, l=5, q=8380417, eta=4, tau=49, beta=196,
 * gamma1=2^19, gamma2=(q-1)/32=261888, omega=55 */
#define BVM_MLDSA65_SEED_BYTES   32u
#define BVM_MLDSA65_PK_BYTES     1952u
#define BVM_MLDSA65_SK_BYTES     4032u
#define BVM_MLDSA65_SIG_BYTES    3309u

/* Hybrid Ed25519 + ML-DSA-65 (both classical AND post-quantum required) */
#define BVM_HYBRID_SIG_PK_BYTES  (32u + BVM_MLDSA65_PK_BYTES)
#define BVM_HYBRID_SIG_SK_BYTES  (64u + BVM_MLDSA65_SK_BYTES)
#define BVM_HYBRID_SIG_BYTES     (64u + BVM_MLDSA65_SIG_BYTES)

BVM_API int32_t bvm_mldsa65_keygen(uint8_t pk[BVM_MLDSA65_PK_BYTES],
                                   uint8_t sk[BVM_MLDSA65_SK_BYTES]);
BVM_API int32_t bvm_mldsa65_keygen_derand(const uint8_t seed[BVM_MLDSA65_SEED_BYTES],
                                          uint8_t pk[BVM_MLDSA65_PK_BYTES],
                                          uint8_t sk[BVM_MLDSA65_SK_BYTES]);
BVM_API int32_t bvm_mldsa65_sign(const uint8_t* msg, size_t msg_len,
                                 const uint8_t sk[BVM_MLDSA65_SK_BYTES],
                                 uint8_t sig[BVM_MLDSA65_SIG_BYTES]);
BVM_API int32_t bvm_mldsa65_sign_derand(const uint8_t* msg, size_t msg_len,
                                        const uint8_t sk[BVM_MLDSA65_SK_BYTES],
                                        const uint8_t rnd[32],
                                        uint8_t sig[BVM_MLDSA65_SIG_BYTES]);
BVM_API int32_t bvm_mldsa65_verify(const uint8_t* msg, size_t msg_len,
                                   const uint8_t pk[BVM_MLDSA65_PK_BYTES],
                                   const uint8_t sig[BVM_MLDSA65_SIG_BYTES]);

BVM_API int32_t bvm_hybrid_sig_keygen(uint8_t pk[BVM_HYBRID_SIG_PK_BYTES],
                                      uint8_t sk[BVM_HYBRID_SIG_SK_BYTES]);
BVM_API int32_t bvm_hybrid_sig_keygen_derand(const uint8_t ed_seed[32],
                                             const uint8_t pq_seed[32],
                                             uint8_t pk[BVM_HYBRID_SIG_PK_BYTES],
                                             uint8_t sk[BVM_HYBRID_SIG_SK_BYTES]);
BVM_API int32_t bvm_hybrid_sig_sign(const uint8_t* msg, size_t msg_len,
                                    const uint8_t sk[BVM_HYBRID_SIG_SK_BYTES],
                                    uint8_t sig[BVM_HYBRID_SIG_BYTES]);
BVM_API int32_t bvm_hybrid_sig_verify(const uint8_t* msg, size_t msg_len,
                                      const uint8_t pk[BVM_HYBRID_SIG_PK_BYTES],
                                      const uint8_t sig[BVM_HYBRID_SIG_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* BVM_MLDSA_H */
