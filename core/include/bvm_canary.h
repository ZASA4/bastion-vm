#ifndef BVM_CANARY_H
#define BVM_CANARY_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_canary_engine bvm_canary_engine_t;

BVM_API bvm_canary_engine_t* bvm_canary_create(const uint8_t master_key[32],
                                               const char* session_id);
BVM_API void bvm_canary_destroy(bvm_canary_engine_t* eng);

BVM_API int32_t bvm_canary_token_visible(const bvm_canary_engine_t* eng,
                                         char* out, size_t out_cap);

BVM_API int32_t bvm_canary_token_zw(const bvm_canary_engine_t* eng,
                                    char* out, size_t out_cap);

BVM_API int32_t bvm_canary_scan_outbound(bvm_canary_engine_t* eng,
                                         const char* text, size_t len);

BVM_API int bvm_canary_is_killed(const bvm_canary_engine_t* eng);
BVM_API void bvm_canary_reset_kill(bvm_canary_engine_t* eng);

#ifdef __cplusplus
}
#endif

#endif /* BVM_CANARY_H */
