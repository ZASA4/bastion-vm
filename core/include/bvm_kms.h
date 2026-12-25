#ifndef BVM_KMS_H
#define BVM_KMS_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_KMS_KID_LEN 16u
#define BVM_SHAMIR_MAX_SHARES 16u
#define BVM_SHAMIR_SECRET_LEN 32u

typedef struct bvm_shamir_share {
  uint8_t index;
  uint8_t value[BVM_SHAMIR_SECRET_LEN];
} bvm_shamir_share_t;

typedef struct bvm_kms bvm_kms_t;

BVM_API int32_t bvm_hkdf_extract(const uint8_t* salt, size_t salt_len,
                                 const uint8_t* ikm, size_t ikm_len,
                                 uint8_t prk[32]);

BVM_API int32_t bvm_hkdf_expand(const uint8_t prk[32],
                                const uint8_t* info, size_t info_len,
                                uint8_t* okm, size_t okm_len);

BVM_API int32_t bvm_shamir_split(const uint8_t secret[32],
                                 uint8_t threshold,
                                 uint8_t total_shares,
                                 const uint8_t rng_seed[32],
                                 bvm_shamir_share_t* out_shares);

BVM_API int32_t bvm_shamir_combine(const bvm_shamir_share_t* shares,
                                   uint8_t count,
                                   uint8_t out_secret[32]);

BVM_API bvm_kms_t* bvm_kms_create(void);
BVM_API void bvm_kms_destroy(bvm_kms_t* kms);

BVM_API int32_t bvm_kms_init_shamir(bvm_kms_t* kms,
                                    const uint8_t root_secret[32],
                                    uint8_t threshold,
                                    uint8_t total_shares,
                                    const uint8_t rng_seed[32],
                                    bvm_shamir_share_t* out_shares);

BVM_API int bvm_kms_is_sealed(const bvm_kms_t* kms);
BVM_API int32_t bvm_kms_seal(bvm_kms_t* kms);
BVM_API int32_t bvm_kms_unseal_share(bvm_kms_t* kms, const bvm_shamir_share_t* share);

BVM_API int32_t bvm_kms_rotate(bvm_kms_t* kms, const char* kid);
BVM_API int32_t bvm_kms_revoke(bvm_kms_t* kms, const char* kid);
BVM_API int32_t bvm_kms_active_kid(const bvm_kms_t* kms, char out_kid[BVM_KMS_KID_LEN]);

BVM_API int32_t bvm_kms_derive_key(const bvm_kms_t* kms,
                                   const uint8_t* info, size_t info_len,
                                   uint8_t out_key[32]);

BVM_API int32_t bvm_kms_sign(const bvm_kms_t* kms,
                             const uint8_t* msg, size_t msg_len,
                             char out_kid[BVM_KMS_KID_LEN],
                             uint8_t out_sig[64]);

BVM_API int32_t bvm_kms_verify(const bvm_kms_t* kms,
                               const char* kid,
                               const uint8_t* msg, size_t msg_len,
                               const uint8_t sig[64]);

#ifdef __cplusplus
}
#endif

#endif /* BVM_KMS_H */
