#ifndef BVM_TX_H
#define BVM_TX_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_tx bvm_tx_t;

BVM_API int32_t bvm_tx_check_path(const char* workspace_root,
                                  const char* candidate_path,
                                  char* out_resolved,
                                  size_t out_cap);

BVM_API int32_t bvm_tx_manifest_sha256(const char* workspace_root,
                                       uint8_t out_hash[32]);

BVM_API bvm_tx_t* bvm_tx_begin(const char* workspace_root);
BVM_API int32_t bvm_tx_commit(bvm_tx_t* tx);
BVM_API int32_t bvm_tx_rollback(bvm_tx_t* tx);
BVM_API int32_t bvm_tx_used_clonefile(const bvm_tx_t* tx);
BVM_API void bvm_tx_destroy(bvm_tx_t* tx);

#ifdef __cplusplus
}
#endif

#endif /* BVM_TX_H */
