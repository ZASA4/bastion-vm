#ifndef BVM_MULTIMODAL_H
#define BVM_MULTIMODAL_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_media_kind {
  BVM_MEDIA_UNKNOWN = 0,
  BVM_MEDIA_PNG = 1,
  BVM_MEDIA_JPEG = 2,
  BVM_MEDIA_PDF = 3
} bvm_media_kind_t;

#define BVM_OBF_SPACED    (1u << 0)
#define BVM_OBF_LEET      (1u << 1)
#define BVM_OBF_ROT13     (1u << 2)
#define BVM_OBF_BASE85    (1u << 3)

typedef struct bvm_media_scan_result_s {
  uint32_t kind;
  uint8_t blocked;
  uint8_t polyglot_detected;
  uint32_t obfuscation_flags;
  uint32_t extracted_chunks;
  char reason[96];
} bvm_media_scan_result_t;

/* Zero-dep binary container scanner for PNG (tEXt/iTXt/zTXt), JPEG (COM/APP1/APP13),
 * and PDF (/OpenAction, /JS, /JavaScript, /Launch, /URI, text streams) with
 * de-obfuscation (spacing, leetspeak, ROT13, ASCII85) fed into Injection + I18n guards. */
BVM_API int32_t bvm_multimodal_scan(const uint8_t* data, size_t len,
                                    bvm_media_scan_result_t* out);

/* Normalize spaced-out letters, leetspeak, ROT13 & ASCII85 obfuscation vectors. */
BVM_API int32_t bvm_deobfuscate_text(const char* in, size_t in_len,
                                     char* out, size_t out_cap,
                                     uint32_t* out_flags);

#ifdef __cplusplus
}
#endif

#endif /* BVM_MULTIMODAL_H */
