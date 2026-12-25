#ifndef BVM_QUORUM_H
#define BVM_QUORUM_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_QUORUM_MAX_SIGNERS 16u

typedef struct bvm_quorum_policy {
  uint32_t threshold_m;
  uint32_t signer_count_n;
  uint8_t signer_pks[BVM_QUORUM_MAX_SIGNERS][32];
} bvm_quorum_policy_t;

typedef struct bvm_quorum_proposal {
  uint8_t action_sha256[32];
  uint64_t nonce;
  uint64_t expiry_epoch;
} bvm_quorum_proposal_t;

typedef struct bvm_quorum_sig {
  uint8_t signer_pk[32];
  uint8_t signature[64];
} bvm_quorum_sig_t;

BVM_API int32_t bvm_quorum_digest(const bvm_quorum_proposal_t* prop,
                                  uint8_t out_digest[32]);

BVM_API int32_t bvm_quorum_sign(const bvm_quorum_proposal_t* prop,
                                const uint8_t sk[64],
                                bvm_quorum_sig_t* out_sig);

BVM_API int32_t bvm_quorum_verify(const bvm_quorum_policy_t* policy,
                                  const bvm_quorum_proposal_t* prop,
                                  const bvm_quorum_sig_t* sigs,
                                  uint32_t sig_count,
                                  uint64_t now_epoch,
                                  uint32_t* out_valid_signers);

#ifdef __cplusplus
}
#endif

#endif /* BVM_QUORUM_H */
