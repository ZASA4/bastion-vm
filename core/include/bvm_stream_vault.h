#ifndef BVM_STREAM_VAULT_H
#define BVM_STREAM_VAULT_H

#include "bvm_abi.h"
#include "bvm_vault.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_stream_vault bvm_stream_vault_t;

BVM_API bvm_stream_vault_t* bvm_stream_vault_create(const uint8_t master_key[32],
                                                    const char* session_id);
BVM_API void bvm_stream_vault_destroy(bvm_stream_vault_t* sv);

BVM_API int32_t bvm_stream_vault_redact_chunk(bvm_stream_vault_t* sv,
                                              const char* chunk, size_t chunk_len,
                                              char* out, size_t out_cap,
                                              size_t* out_len);

BVM_API int32_t bvm_stream_vault_redact_flush(bvm_stream_vault_t* sv,
                                              char* out, size_t out_cap,
                                              size_t* out_len);

BVM_API int32_t bvm_stream_vault_restore_chunk(bvm_stream_vault_t* sv,
                                               const char* chunk, size_t chunk_len,
                                               char* out, size_t out_cap,
                                               size_t* out_len);

BVM_API int32_t bvm_stream_vault_restore_flush(bvm_stream_vault_t* sv,
                                               char* out, size_t out_cap,
                                               size_t* out_len);

BVM_API bvm_vault_t* bvm_stream_vault_inner(bvm_stream_vault_t* sv);

#ifdef __cplusplus
}
#endif

#endif /* BVM_STREAM_VAULT_H */
