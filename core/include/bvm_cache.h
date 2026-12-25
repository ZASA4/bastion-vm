#ifndef BVM_CACHE_H
#define BVM_CACHE_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_cache bvm_cache_t;

typedef enum bvm_idemp_state {
  BVM_IDEMP_NEW = 0,
  BVM_IDEMP_DUPLICATE = 1,
  BVM_IDEMP_CONFLICT = 2
} bvm_idemp_state_t;

BVM_API bvm_cache_t* bvm_cache_create(const uint8_t master_key[32],
                                      const uint8_t policy_hash[32]);
BVM_API void bvm_cache_destroy(bvm_cache_t* cache);

BVM_API int32_t bvm_cache_set_policy_hash(bvm_cache_t* cache,
                                          const uint8_t policy_hash[32]);

BVM_API int32_t bvm_idemp_check(bvm_cache_t* cache,
                                const char* tenant_id,
                                const char* idempotency_key,
                                const uint8_t* payload, size_t payload_len,
                                uint64_t now_epoch,
                                uint8_t* out_state,
                                uint8_t* out_verdict);

BVM_API int32_t bvm_idemp_commit(bvm_cache_t* cache,
                                 const char* tenant_id,
                                 const char* idempotency_key,
                                 const uint8_t* payload, size_t payload_len,
                                 uint64_t now_epoch, uint64_t ttl_sec,
                                 uint8_t verdict);

BVM_API int32_t bvm_resp_cache_put(bvm_cache_t* cache,
                                   const char* tenant_id,
                                   const uint8_t* prompt, size_t prompt_len,
                                   const uint8_t* response, size_t resp_len,
                                   uint64_t now_epoch, uint64_t ttl_sec);

BVM_API int32_t bvm_resp_cache_get(bvm_cache_t* cache,
                                   const char* tenant_id,
                                   const uint8_t* prompt, size_t prompt_len,
                                   uint64_t now_epoch,
                                   uint8_t* out_resp, size_t resp_cap,
                                   size_t* out_len);

BVM_API uint64_t bvm_resp_cache_hits(const bvm_cache_t* cache);
BVM_API uint64_t bvm_resp_cache_misses(const bvm_cache_t* cache);

#ifdef __cplusplus
}
#endif

#endif /* BVM_CACHE_H */
