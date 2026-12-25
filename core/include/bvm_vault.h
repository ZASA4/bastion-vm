#ifndef BVM_VAULT_H
#define BVM_VAULT_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_pii_kind {
  BVM_PII_API_KEY = 1,
  BVM_PII_JWT = 2,
  BVM_PII_PEM_KEY = 3,
  BVM_PII_CREDIT_CARD = 4,
  BVM_PII_IBAN = 5,
  BVM_PII_EMAIL = 6,
  BVM_PII_IPV4 = 7,
  BVM_PII_SSN = 8,
  BVM_PII_PHONE = 9
} bvm_pii_kind_t;

typedef struct bvm_pii_span {
  uint32_t offset;
  uint32_t length;
  uint32_t kind;
} bvm_pii_span_t;

typedef struct bvm_vault bvm_vault_t;

BVM_API int32_t bvm_pii_scan(const char* text, size_t len,
                             bvm_pii_span_t* out_spans,
                             uint32_t max_spans,
                             uint32_t* out_count);

BVM_API int bvm_pii_luhn_valid(const char* digits, size_t len);
BVM_API int bvm_pii_iban_valid(const char* iban, size_t len);

BVM_API bvm_vault_t* bvm_vault_create(const uint8_t master_key[32],
                                      const char* session_id);
BVM_API void bvm_vault_destroy(bvm_vault_t* vault);

BVM_API int32_t bvm_vault_redact(bvm_vault_t* vault,
                                 const char* input, size_t in_len,
                                 char* output, size_t out_cap,
                                 size_t* out_len,
                                 uint32_t* out_redacted_count);

BVM_API int32_t bvm_vault_restore(const bvm_vault_t* vault,
                                  const char* input, size_t in_len,
                                  char* output, size_t out_cap,
                                  size_t* out_len);

#ifdef __cplusplus
}
#endif

#endif /* BVM_VAULT_H */
