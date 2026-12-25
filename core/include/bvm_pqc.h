#ifndef BVM_PQC_H
#define BVM_PQC_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* FIPS 203 ML-KEM-768 parameters (k=3, n=256, q=3329, eta1=2, eta2=2) */
#define BVM_MLKEM768_SEED_BYTES 64u
#define BVM_MLKEM768_PK_BYTES   1184u
#define BVM_MLKEM768_SK_BYTES   2400u
#define BVM_MLKEM768_CT_BYTES   1088u
#define BVM_MLKEM768_SS_BYTES   32u

/* Hybrid X25519 + ML-KEM-768 KEM sizes */
#define BVM_HYBRID_KEM_PK_BYTES (32u + BVM_MLKEM768_PK_BYTES)
#define BVM_HYBRID_KEM_SK_BYTES (32u + BVM_MLKEM768_SK_BYTES)
#define BVM_HYBRID_KEM_CT_BYTES (32u + BVM_MLKEM768_CT_BYTES)
#define BVM_HYBRID_KEM_SS_BYTES 32u

/* FIPS 202 SHA3 / SHAKE */
BVM_API int32_t bvm_sha3_256(const uint8_t* data, size_t len, uint8_t out[32]);
BVM_API int32_t bvm_sha3_512(const uint8_t* data, size_t len, uint8_t out[64]);
BVM_API int32_t bvm_shake128(const uint8_t* data, size_t len, uint8_t* out, size_t out_len);
BVM_API int32_t bvm_shake256(const uint8_t* data, size_t len, uint8_t* out, size_t out_len);

/* FIPS 203 ML-KEM-768 (pure C++20, constant-time implicit rejection) */
BVM_API int32_t bvm_mlkem768_keygen(uint8_t pk[BVM_MLKEM768_PK_BYTES],
                                    uint8_t sk[BVM_MLKEM768_SK_BYTES]);
BVM_API int32_t bvm_mlkem768_keygen_derand(const uint8_t coins[BVM_MLKEM768_SEED_BYTES],
                                           uint8_t pk[BVM_MLKEM768_PK_BYTES],
                                           uint8_t sk[BVM_MLKEM768_SK_BYTES]);
BVM_API int32_t bvm_mlkem768_encaps(const uint8_t pk[BVM_MLKEM768_PK_BYTES],
                                    uint8_t ct[BVM_MLKEM768_CT_BYTES],
                                    uint8_t ss[BVM_MLKEM768_SS_BYTES]);
BVM_API int32_t bvm_mlkem768_encaps_derand(const uint8_t pk[BVM_MLKEM768_PK_BYTES],
                                           const uint8_t coins[32],
                                           uint8_t ct[BVM_MLKEM768_CT_BYTES],
                                           uint8_t ss[BVM_MLKEM768_SS_BYTES]);
BVM_API int32_t bvm_mlkem768_decaps(const uint8_t ct[BVM_MLKEM768_CT_BYTES],
                                    const uint8_t sk[BVM_MLKEM768_SK_BYTES],
                                    uint8_t ss[BVM_MLKEM768_SS_BYTES]);

/* Hybrid X25519 + ML-KEM-768 KEM (SHA3-256 domain-separated combiner) */
BVM_API int32_t bvm_hybrid_kem_keygen(uint8_t pk[BVM_HYBRID_KEM_PK_BYTES],
                                      uint8_t sk[BVM_HYBRID_KEM_SK_BYTES]);
BVM_API int32_t bvm_hybrid_kem_encaps(const uint8_t pk[BVM_HYBRID_KEM_PK_BYTES],
                                      uint8_t ct[BVM_HYBRID_KEM_CT_BYTES],
                                      uint8_t ss[BVM_HYBRID_KEM_SS_BYTES]);
BVM_API int32_t bvm_hybrid_kem_decaps(const uint8_t ct[BVM_HYBRID_KEM_CT_BYTES],
                                      const uint8_t sk[BVM_HYBRID_KEM_SK_BYTES],
                                      const uint8_t pk[BVM_HYBRID_KEM_PK_BYTES],
                                      uint8_t ss[BVM_HYBRID_KEM_SS_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* BVM_PQC_H */
