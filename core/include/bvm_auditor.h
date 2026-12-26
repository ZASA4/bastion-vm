#ifndef BVM_AUDITOR_H
#define BVM_AUDITOR_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_AUDIT_COMPLIANT       0u
#define BVM_AUDIT_DRIFT_POLICY    (1u << 0)
#define BVM_AUDIT_DRIFT_KRL       (1u << 1)
#define BVM_AUDIT_DRIFT_POST      (1u << 2)
#define BVM_AUDIT_DRIFT_WAL_ROOT  (1u << 3)

typedef struct bvm_audit_snapshot_s {
  uint8_t active_policy_hash[32];
  uint8_t raft_committed_policy_hash[32];
  uint64_t raft_term;
  uint32_t krl_version_local;
  uint32_t krl_version_cluster;
  int post_passed;
  uint8_t wal_root_local[32];
  uint8_t wal_root_expected[32];
  uint64_t wal_size;
  uint64_t ts_unix_s;
} bvm_audit_snapshot_t;

typedef struct bvm_audit_attestation_s {
  uint32_t drift_mask;       /* 0 == BVM_AUDIT_COMPLIANT */
  uint64_t raft_term;
  uint64_t wal_size;
  uint64_t ts_unix_s;
  char status[24];           /* "COMPLIANT" or "DRIFT_DETECTED" */
  uint8_t digest[32];
  uint8_t sig[64];
} bvm_audit_attestation_t;

/* Cross-check JIT policy hash, Raft committed term, KRL, POST, and RFC 6962 WAL root. */
BVM_API int32_t bvm_auditor_evaluate(const bvm_audit_snapshot_t* snap,
                                     const uint8_t signer_sk[64],
                                     bvm_audit_attestation_t* out);

BVM_API int32_t bvm_auditor_verify(const bvm_audit_attestation_t* att,
                                   const uint8_t signer_pk[32]);

#ifdef __cplusplus
}
#endif

#endif /* BVM_AUDITOR_H */
