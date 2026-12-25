#ifndef BVM_POST_H
#define BVM_POST_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

enum bvm_post_kat_bits {
  BVM_POST_KAT_SHA256   = 1u << 0,
  BVM_POST_KAT_SHA3_256 = 1u << 1,
  BVM_POST_KAT_AEAD     = 1u << 2,
  BVM_POST_KAT_ED25519  = 1u << 3,
  BVM_POST_KAT_X25519   = 1u << 4,
  BVM_POST_KAT_HKDF     = 1u << 5,
  BVM_POST_KAT_SHAMIR   = 1u << 6,
  BVM_POST_KAT_MLKEM768 = 1u << 7,
  BVM_POST_KAT_ALL      = 0xffu
};

typedef struct bvm_post_report {
  uint32_t passed;
  uint32_t kat_mask;
  uint32_t elapsed_us;
  uint32_t binary_digest_ok;
  uint8_t binary_sha256[32];
  uint8_t signer_pk[32];
  uint8_t signature[64];
} bvm_post_report_t;

BVM_API int32_t bvm_post_binary_digest(uint8_t out_sha256[32]);
BVM_API void bvm_post_set_fault_inject(uint32_t fault_kat_mask);
BVM_API int32_t bvm_post_run(const uint8_t signer_sk[64], bvm_post_report_t* out_report);
BVM_API int32_t bvm_post_verify_report(const bvm_post_report_t* report,
                                       const uint8_t trusted_pk[32]);

#ifdef __cplusplus
}
#endif

#endif /* BVM_POST_H */
