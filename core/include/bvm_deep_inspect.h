#ifndef BVM_DEEP_INSPECT_H
#define BVM_DEEP_INSPECT_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_DEEP_MAX_DEPTH  8u
#define BVM_DEEP_MAX_BYTES  262144u /* 256 KB zip-bomb ceiling */

typedef struct bvm_deep_result_s {
  uint8_t secret_found;
  uint8_t bomb_guarded;
  uint32_t max_depth_seen;
  uint32_t decoded_layers;
  uint32_t pii_count;
} bvm_deep_result_t;

/* Recursively unpack Base64, URL-encoding, JSON escapes, CSV/XML and scan for PII/secrets. */
BVM_API int32_t bvm_deep_inspect_pii(const char* input, size_t len,
                                     bvm_deep_result_t* out);

/* Zero-width HMAC-SHA256 forensic watermark encoder/decoder (64-bit tag). */
BVM_API int32_t bvm_watermark_embed(const char* text, size_t text_len,
                                    const uint8_t key[32],
                                    const char* tenant_id,
                                    char* out, size_t out_cap,
                                    size_t* out_len);

BVM_API int32_t bvm_watermark_verify(const char* text, size_t text_len,
                                     const uint8_t key[32],
                                     const char* expected_tenant_id,
                                     int* out_valid);

#ifdef __cplusplus
}
#endif

#endif /* BVM_DEEP_INSPECT_H */
