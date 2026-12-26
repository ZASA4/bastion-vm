#ifndef BVM_AES_GCM_H
#define BVM_AES_GCM_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_AES256_KEY_BYTES 32u
#define BVM_AES_GCM_IV_BYTES 12u
#define BVM_AES_GCM_TAG_BYTES 16u

/* NIST SP 800-38D AES-256-GCM (ARMv8 AES+PMULL when available, else scalar parity). */
BVM_API int32_t bvm_aes256_gcm_encrypt(const uint8_t key[BVM_AES256_KEY_BYTES],
                                       const uint8_t iv[BVM_AES_GCM_IV_BYTES],
                                       const uint8_t* aad, size_t aad_len,
                                       const uint8_t* pt, size_t len,
                                       uint8_t* ct,
                                       uint8_t tag[BVM_AES_GCM_TAG_BYTES]);

BVM_API int32_t bvm_aes256_gcm_decrypt(const uint8_t key[BVM_AES256_KEY_BYTES],
                                       const uint8_t iv[BVM_AES_GCM_IV_BYTES],
                                       const uint8_t* aad, size_t aad_len,
                                       const uint8_t* ct, size_t len,
                                       const uint8_t tag[BVM_AES_GCM_TAG_BYTES],
                                       uint8_t* pt);

/* Explicit scalar reference entrypoints for HW-vs-Scalar differential verification. */
BVM_API int32_t bvm_aes256_gcm_encrypt_scalar(const uint8_t key[BVM_AES256_KEY_BYTES],
                                              const uint8_t iv[BVM_AES_GCM_IV_BYTES],
                                              const uint8_t* aad, size_t aad_len,
                                              const uint8_t* pt, size_t len,
                                              uint8_t* ct,
                                              uint8_t tag[BVM_AES_GCM_TAG_BYTES]);

BVM_API int32_t bvm_aes256_gcm_decrypt_scalar(const uint8_t key[BVM_AES256_KEY_BYTES],
                                              const uint8_t iv[BVM_AES_GCM_IV_BYTES],
                                              const uint8_t* aad, size_t aad_len,
                                              const uint8_t* ct, size_t len,
                                              const uint8_t tag[BVM_AES_GCM_TAG_BYTES],
                                              uint8_t* pt);

/* Returns 1 if ARMv8 AES+PMULL hardware path is compiled in, else 0. */
BVM_API int bvm_aes256_gcm_has_hw(void);

/* 3-Tier Envelope KMS: Shamir Root -> HKDF KEK (versioned) -> Random per-object DEK. */
typedef struct bvm_kms_envelope_s {
  uint32_t key_version;
  uint8_t kek_iv[BVM_AES_GCM_IV_BYTES];
  uint8_t wrapped_dek[BVM_AES256_KEY_BYTES];
  uint8_t kek_tag[BVM_AES_GCM_TAG_BYTES];
  uint8_t data_iv[BVM_AES_GCM_IV_BYTES];
  uint8_t data_tag[BVM_AES_GCM_TAG_BYTES];
} bvm_kms_envelope_t;

BVM_API int32_t bvm_kms_envelope_seal(const uint8_t root_key[32],
                                      uint32_t key_version,
                                      const char* tenant_id,
                                      const char* purpose,
                                      const uint8_t* pt, size_t len,
                                      uint8_t* ct,
                                      bvm_kms_envelope_t* out_env);

BVM_API int32_t bvm_kms_envelope_open(const uint8_t root_key[32],
                                      const char* tenant_id,
                                      const char* purpose,
                                      const bvm_kms_envelope_t* env,
                                      const uint8_t* ct, size_t len,
                                      uint8_t* pt);

BVM_API int32_t bvm_kms_envelope_rewrap(const uint8_t root_key[32],
                                        uint32_t new_key_version,
                                        const char* tenant_id,
                                        const char* purpose,
                                        const bvm_kms_envelope_t* old_env,
                                        bvm_kms_envelope_t* new_env);

#ifdef __cplusplus
}
#endif

#endif /* BVM_AES_GCM_H */
