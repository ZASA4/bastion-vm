#ifndef BVM_I18N_GUARD_H
#define BVM_I18N_GUARD_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_i18n_result_s {
  uint8_t blocked;
  uint32_t homoglyph_hits;
  uint32_t digit_norm_hits;
  uint32_t lang_rule_hits;
  char matched_lang[8];
} bvm_i18n_result_t;

/* Normalize UTF-8 confusable homoglyphs (Cyrillic/Greek/Fullwidth/Math -> ASCII)
 * and Arabic-Indic / Eastern-Arabic digits -> ASCII digits. */
BVM_API int32_t bvm_i18n_normalize(const char* in, size_t in_len,
                                   char* out, size_t out_cap,
                                   size_t* out_len,
                                   uint32_t* out_homoglyphs,
                                   uint32_t* out_digits);

/* Scan normalized text against EN/AR/ES/FR/DE injection patterns. */
BVM_API int32_t bvm_i18n_scan(const char* in, size_t in_len,
                              bvm_i18n_result_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_I18N_GUARD_H */
