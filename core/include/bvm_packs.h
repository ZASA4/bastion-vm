#ifndef BVM_PACKS_H
#define BVM_PACKS_H

#include "bvm_abi.h"
#include "bvm_smt_prover.h"
#include "bvm_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_pack_id {
  BVM_PACK_PCI_DSS_4     = 1,
  BVM_PACK_HIPAA         = 2,
  BVM_PACK_DEFENSE_CNSA2 = 3,
  BVM_PACK_EU_AI_ACT     = 4
} bvm_pack_id_t;

typedef struct bvm_pack_meta_s {
  uint32_t pack_id;
  char name[32];
  char standard_ref[48];
  uint8_t require_pq_crypto;
  uint8_t require_pii_vault;
  uint8_t require_mtls;
  uint8_t require_audit_wal;
} bvm_pack_meta_t;

BVM_API int32_t bvm_pack_get_meta(uint32_t pack_id, bvm_pack_meta_t* out);
BVM_API int32_t bvm_pack_get_dsl(uint32_t pack_id, const char** out_dsl, size_t* out_len);
BVM_API int32_t bvm_pack_compile(uint32_t pack_id, bvm_program_t* out_prog);
BVM_API int32_t bvm_pack_get_smt(uint32_t pack_id, bvm_smt_policy_t* out_smt);
BVM_API int32_t bvm_pack_verify_conflict_free(uint32_t pack_id, bvm_smt_min_report_t* out_rep);
BVM_API int32_t bvm_pack_sign_digest(uint32_t pack_id, const uint8_t sk[64],
                                     uint8_t out_hash[32], uint8_t out_sig[64]);

#ifdef __cplusplus
}
#endif

#endif /* BVM_PACKS_H */
