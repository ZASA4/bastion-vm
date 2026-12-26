#ifndef BVM_HSM_H
#define BVM_HSM_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_HSM_USAGE_SIGN_ONLY  1u
#define BVM_HSM_USAGE_WRAP_ONLY  2u

#define BVM_HSM_MAX_KEYS         32u
#define BVM_HSM_MAX_DEK_BYTES    64u

typedef struct bvm_hsm_session bvm_hsm_session_t;

typedef struct bvm_hsm_wrapped_dek_s {
  uint32_t kek_id;
  uint8_t nonce[12];
  uint8_t ciphertext[BVM_HSM_MAX_DEK_BYTES];
  size_t dek_len;
  uint8_t tag[16];
} bvm_hsm_wrapped_dek_t;

/* PKCS#11-aligned sovereign HSM provider vtable (Thales / CloudHSM / YubiHSM pluggable). */
typedef struct bvm_hsm_vtable_s {
  int32_t (*open_session)(const uint8_t pin_seed[32], bvm_hsm_session_t** out_sess);
  int32_t (*generate_key)(bvm_hsm_session_t* sess, uint32_t key_id, uint32_t usage_flags,
                          uint8_t out_pub_pk[32]);
  int32_t (*sign_ed25519)(bvm_hsm_session_t* sess, uint32_t key_id,
                          const uint8_t* msg, size_t msg_len, uint8_t out_sig[64]);
  int32_t (*wrap_dek)(bvm_hsm_session_t* sess, uint32_t kek_id,
                      const uint8_t* dek, size_t dek_len, const uint8_t nonce[12],
                      bvm_hsm_wrapped_dek_t* out_wrapped);
  int32_t (*unwrap_dek)(bvm_hsm_session_t* sess, const bvm_hsm_wrapped_dek_t* wrapped,
                        uint8_t* out_dek, size_t out_cap, size_t* out_len);
  void (*zeroize_session)(bvm_hsm_session_t* sess);
} bvm_hsm_vtable_t;

BVM_API const bvm_hsm_vtable_t* bvm_hsm_default_vtable(void);

BVM_API int32_t bvm_hsm_open(const uint8_t pin_seed[32], bvm_hsm_session_t** out_sess);
BVM_API int32_t bvm_hsm_generate_key(bvm_hsm_session_t* sess, uint32_t key_id,
                                     uint32_t usage_flags, uint8_t out_pub_pk[32]);
BVM_API int32_t bvm_hsm_sign(bvm_hsm_session_t* sess, uint32_t key_id,
                             const uint8_t* msg, size_t msg_len, uint8_t out_sig[64]);
BVM_API int32_t bvm_hsm_wrap_dek(bvm_hsm_session_t* sess, uint32_t kek_id,
                                 const uint8_t* dek, size_t dek_len, const uint8_t nonce[12],
                                 bvm_hsm_wrapped_dek_t* out_wrapped);
BVM_API int32_t bvm_hsm_unwrap_dek(bvm_hsm_session_t* sess,
                                   const bvm_hsm_wrapped_dek_t* wrapped,
                                   uint8_t* out_dek, size_t out_cap, size_t* out_len);

/* Zero-downtime online DEK envelope re-wrapping from old_kek_id -> new_kek_id
 * strictly inside enclave memory, immediately zeroizing temporary plaintext DEK. */
BVM_API int32_t bvm_hsm_rewrap_dek(bvm_hsm_session_t* sess,
                                   const bvm_hsm_wrapped_dek_t* old_wrapped,
                                   uint32_t new_kek_id,
                                   const uint8_t new_nonce[12],
                                   bvm_hsm_wrapped_dek_t* out_new_wrapped);

BVM_API void bvm_hsm_close(bvm_hsm_session_t* sess);

#ifdef __cplusplus
}
#endif

#endif /* BVM_HSM_H */
