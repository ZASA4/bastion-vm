#ifndef BVM_TENANT_H
#define BVM_TENANT_H

#include "bvm_abi.h"
#include "bvm_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_MAX_TENANTS 64u

typedef struct bvm_tenant_mgr bvm_tenant_mgr_t;

BVM_API bvm_tenant_mgr_t* bvm_tenant_mgr_create(const uint8_t master_root[32]);
BVM_API void bvm_tenant_mgr_destroy(bvm_tenant_mgr_t* mgr);

BVM_API int32_t bvm_tenant_register(bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                    const char* policy_dsl, size_t dsl_len,
                                    double budget_limit);

BVM_API int32_t bvm_tenant_quarantine(bvm_tenant_mgr_t* mgr, const char* tenant_id, int quarantined);

BVM_API int32_t bvm_tenant_eval(bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                const bvm_request_ctx_t* ctx, bvm_exec_result_t* out_res);

BVM_API int32_t bvm_tenant_derive_key(const bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                      uint8_t out_key[32]);

BVM_API int32_t bvm_tenant_cache_put(bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                     const uint8_t* req, size_t req_len,
                                     const uint8_t* resp, size_t resp_len, uint64_t now_s);

BVM_API int32_t bvm_tenant_cache_get(bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                     const uint8_t* req, size_t req_len, uint64_t now_s,
                                     uint8_t* out, size_t out_cap, size_t* out_len);

BVM_API uint32_t bvm_tenant_active_count(const bvm_tenant_mgr_t* mgr);

#ifdef __cplusplus
}
#endif

#endif /* BVM_TENANT_H */
