#ifndef BVM_CRYPTO_H
#define BVM_CRYPTO_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_SHA256_SIZE 32u
#define BVM_SHA512_SIZE 64u
#define BVM_AEAD_KEY_SIZE 32u
#define BVM_AEAD_NONCE_SIZE 12u
#define BVM_AEAD_TAG_SIZE 16u
#define BVM_ED25519_SEED_SIZE 32u
#define BVM_ED25519_PK_SIZE 32u
#define BVM_ED25519_SK_SIZE 64u
#define BVM_ED25519_SIG_SIZE 64u

BVM_API void bvm_secure_zero(void* ptr, size_t len);
BVM_API int bvm_ct_equal(const uint8_t* a, const uint8_t* b, size_t len);

BVM_API int32_t bvm_sha256(const uint8_t* data, size_t len, uint8_t out[32]);
BVM_API int32_t bvm_sha512(const uint8_t* data, size_t len, uint8_t out[64]);
BVM_API int32_t bvm_hmac_sha256(const uint8_t* key, size_t key_len,
                                const uint8_t* data, size_t data_len,
                                uint8_t out[32]);

BVM_API int32_t bvm_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                                 const uint8_t* aad, size_t aad_len,
                                 const uint8_t* pt, size_t pt_len,
                                 uint8_t* ct, uint8_t tag[16]);

BVM_API int32_t bvm_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                                 const uint8_t* aad, size_t aad_len,
                                 const uint8_t* ct, size_t ct_len,
                                 const uint8_t tag[16], uint8_t* pt);

BVM_API int32_t bvm_ed25519_keypair(const uint8_t seed[32],
                                    uint8_t pk[32], uint8_t sk[64]);

BVM_API int32_t bvm_ed25519_sign(const uint8_t* msg, size_t msg_len,
                                 const uint8_t sk[64], uint8_t sig[64]);

BVM_API int32_t bvm_ed25519_verify(const uint8_t* msg, size_t msg_len,
                                   const uint8_t pk[32], const uint8_t sig[64]);

BVM_API int32_t bvm_ed25519_verify_batch(const uint8_t* const* msgs,
                                         const size_t* msg_lens,
                                         const uint8_t* const* pks,
                                         const uint8_t* const* sigs,
                                         size_t count);

BVM_API int32_t bvm_x25519_scalarmult(const uint8_t scalar[32],
                                      const uint8_t u[32], uint8_t out[32]);

BVM_API int32_t bvm_x25519_pubkey(const uint8_t scalar[32], uint8_t pk[32]);

BVM_API int32_t bvm_random_bytes(uint8_t* out, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* BVM_CRYPTO_H */
