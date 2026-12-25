#include "bvm_quorum.h"
#include "bvm_crypto.h"

#include <cstring>

namespace {

void encode_u64_le(uint8_t* p, uint64_t v) {
  for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}

int find_authorized_pk(const bvm_quorum_policy_t* policy, const uint8_t pk[32]) {
  for (uint32_t i = 0; i < policy->signer_count_n; ++i) {
    if (bvm_ct_equal(policy->signer_pks[i], pk, 32)) return static_cast<int>(i);
  }
  return -1;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_quorum_digest(const bvm_quorum_proposal_t* prop,
                                  uint8_t out_digest[32]) {
  if (prop == nullptr || out_digest == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t buf[56]{};
  std::memcpy(buf, "BVMQRM1!", 8);
  std::memcpy(buf + 8, prop->action_sha256, 32);
  encode_u64_le(buf + 40, prop->nonce);
  encode_u64_le(buf + 48, prop->expiry_epoch);
  return bvm_sha256(buf, sizeof(buf), out_digest);
}

BVM_API int32_t bvm_quorum_sign(const bvm_quorum_proposal_t* prop,
                                const uint8_t sk[64],
                                bvm_quorum_sig_t* out_sig) {
  if (prop == nullptr || sk == nullptr || out_sig == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t digest[32]{};
  const int32_t st = bvm_quorum_digest(prop, digest);
  if (st != BVM_OK) return st;
  std::memcpy(out_sig->signer_pk, sk + 32, 32);
  return bvm_ed25519_sign(digest, 32, sk, out_sig->signature);
}

BVM_API int32_t bvm_quorum_verify(const bvm_quorum_policy_t* policy,
                                  const bvm_quorum_proposal_t* prop,
                                  const bvm_quorum_sig_t* sigs,
                                  uint32_t sig_count,
                                  uint64_t now_epoch,
                                  uint32_t* out_valid_signers) {
  if (out_valid_signers != nullptr) *out_valid_signers = 0;
  if (policy == nullptr || prop == nullptr || (sig_count > 0 && sigs == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  if (policy->threshold_m == 0 || policy->signer_count_n == 0 ||
      policy->signer_count_n > BVM_QUORUM_MAX_SIGNERS ||
      policy->threshold_m > policy->signer_count_n) {
    return BVM_ERR_INVALID_ARG;
  }
  if (now_epoch > prop->expiry_epoch) return BVM_ERR_QUORUM_FAIL;

  uint8_t digest[32]{};
  const int32_t ds = bvm_quorum_digest(prop, digest);
  if (ds != BVM_OK) return ds;

  uint8_t seen[BVM_QUORUM_MAX_SIGNERS]{};
  uint32_t valid = 0;
  for (uint32_t i = 0; i < sig_count; ++i) {
    const int idx = find_authorized_pk(policy, sigs[i].signer_pk);
    if (idx < 0 || seen[idx]) continue;  // ignore unauthorized or duplicate signer
    if (bvm_ed25519_verify(digest, 32, policy->signer_pks[idx], sigs[i].signature) == BVM_OK) {
      seen[idx] = 1;
      ++valid;
    }
  }
  if (out_valid_signers != nullptr) *out_valid_signers = valid;
  return valid >= policy->threshold_m ? BVM_OK : BVM_ERR_QUORUM_FAIL;
}

}  // extern "C"
