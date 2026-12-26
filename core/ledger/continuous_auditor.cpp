#include "bvm_auditor.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {

void put_u64_le(uint8_t* dst, uint64_t v) {
  for (int i = 0; i < 8; ++i) dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}

void put_u32_le(uint8_t* dst, uint32_t v) {
  for (int i = 0; i < 4; ++i) dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}

void compute_attestation_digest(const bvm_audit_attestation_t* a, uint8_t out[32]) {
  uint8_t buf[96]{};
  size_t off = 0;
  std::memcpy(buf + off, "BVM_AUD_V1", 10); off += 10;
  put_u32_le(buf + off, a->drift_mask); off += 4;
  put_u64_le(buf + off, a->raft_term); off += 8;
  put_u64_le(buf + off, a->wal_size); off += 8;
  put_u64_le(buf + off, a->ts_unix_s); off += 8;
  std::memcpy(buf + off, a->status, 24); off += 24;
  bvm_sha256(buf, off, out);
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_auditor_evaluate(const bvm_audit_snapshot_t* snap,
                                     const uint8_t signer_sk[64],
                                     bvm_audit_attestation_t* out) {
  if (snap == nullptr || signer_sk == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  uint32_t mask = BVM_AUDIT_COMPLIANT;
  if (!bvm_ct_equal(snap->active_policy_hash, snap->raft_committed_policy_hash, 32)) {
    mask |= BVM_AUDIT_DRIFT_POLICY;
  }
  if (snap->krl_version_local < snap->krl_version_cluster) {
    mask |= BVM_AUDIT_DRIFT_KRL;
  }
  if (!snap->post_passed) {
    mask |= BVM_AUDIT_DRIFT_POST;
  }
  if (!bvm_ct_equal(snap->wal_root_local, snap->wal_root_expected, 32)) {
    mask |= BVM_AUDIT_DRIFT_WAL_ROOT;
  }
  out->drift_mask = mask;
  out->raft_term = snap->raft_term;
  out->wal_size = snap->wal_size;
  out->ts_unix_s = snap->ts_unix_s;
  std::snprintf(out->status, sizeof(out->status), "%s",
                mask == BVM_AUDIT_COMPLIANT ? "COMPLIANT" : "DRIFT_DETECTED");
  compute_attestation_digest(out, out->digest);
  bvm_ed25519_sign(out->digest, 32, signer_sk, out->sig);
  return BVM_OK;
}

BVM_API int32_t bvm_auditor_verify(const bvm_audit_attestation_t* att,
                                   const uint8_t signer_pk[32]) {
  if (att == nullptr || signer_pk == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t exp[32]{};
  compute_attestation_digest(att, exp);
  if (!bvm_ct_equal(exp, att->digest, 32)) return BVM_ERR_TAMPERED;
  return bvm_ed25519_verify(att->digest, 32, signer_pk, att->sig) == BVM_OK
      ? BVM_OK : BVM_ERR_TAMPERED;
}

}  // extern "C"
