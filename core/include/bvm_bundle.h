#ifndef BVM_BUNDLE_H
#define BVM_BUNDLE_H

#include "bvm_abi.h"
#include "bvm_crypto.h"
#include "bvm_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_BUNDLE_MAGIC 0x424E444Cu

typedef struct bvm_policy_bundle {
  uint32_t magic;
  uint32_t reserved;
  uint64_t bundle_version;
  uint64_t issued_epoch;
  char tenant_id[32];
  bvm_program_t program;
  uint8_t digest[32];
  uint8_t signer_pk[32];
  uint8_t signature[64];
} bvm_policy_bundle_t;

typedef struct bvm_bundle_store bvm_bundle_store_t;

BVM_API int32_t bvm_bundle_sign(const bvm_program_t* prog,
                                uint64_t bundle_version,
                                uint64_t issued_epoch,
                                const char* tenant_id,
                                const uint8_t sk[64],
                                bvm_policy_bundle_t* out);

BVM_API int32_t bvm_bundle_verify(const bvm_policy_bundle_t* bundle,
                                  const uint8_t trusted_pk[32]);

BVM_API bvm_bundle_store_t* bvm_bundle_store_create(const uint8_t trusted_pk[32]);
BVM_API void bvm_bundle_store_destroy(bvm_bundle_store_t* store);

BVM_API int32_t bvm_bundle_hot_reload(bvm_bundle_store_t* store,
                                      const bvm_policy_bundle_t* candidate);

BVM_API uint64_t bvm_bundle_active_version(const bvm_bundle_store_t* store);

BVM_API int32_t bvm_bundle_store_exec(const bvm_bundle_store_t* store,
                                      const bvm_request_ctx_t* ctx,
                                      uint32_t max_fuel,
                                      bvm_exec_result_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_BUNDLE_H */
