#include "bvm_auditor.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {
int g_fail = 0;
void chk(bool c, const char* m) {
  if (!c) { std::fprintf(stderr, "FAIL[auditor]: %s\n", m); ++g_fail; }
}
}  // namespace

int run_auditor_tests() {
  g_fail = 0;
  uint8_t seed[32]{0x47}, pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);

  bvm_audit_snapshot_t snap{};
  std::memset(snap.active_policy_hash, 0xA1, 32);
  std::memset(snap.raft_committed_policy_hash, 0xA1, 32);
  snap.raft_term = 7;
  snap.krl_version_local = 3;
  snap.krl_version_cluster = 3;
  snap.post_passed = 1;
  std::memset(snap.wal_root_local, 0xB2, 32);
  std::memset(snap.wal_root_expected, 0xB2, 32);
  snap.wal_size = 1024;
  snap.ts_unix_s = 1760000100ull;

  bvm_audit_attestation_t att{};
  chk(bvm_auditor_evaluate(&snap, sk, &att) == BVM_OK, "eval clean");
  chk(att.drift_mask == BVM_AUDIT_COMPLIANT && std::strcmp(att.status, "COMPLIANT") == 0, "status compliant");
  chk(bvm_auditor_verify(&att, pk) == BVM_OK, "verify clean");

  bvm_audit_snapshot_t dpol = snap; dpol.active_policy_hash[0] ^= 0x01;
  bvm_auditor_evaluate(&dpol, sk, &att);
  chk((att.drift_mask & BVM_AUDIT_DRIFT_POLICY) != 0 && std::strcmp(att.status, "DRIFT_DETECTED") == 0, "policy drift");

  bvm_audit_snapshot_t dkrl = snap; dkrl.krl_version_local = 2;
  bvm_auditor_evaluate(&dkrl, sk, &att);
  chk((att.drift_mask & BVM_AUDIT_DRIFT_KRL) != 0, "krl drift");

  bvm_audit_snapshot_t dpost = snap; dpost.post_passed = 0;
  bvm_auditor_evaluate(&dpost, sk, &att);
  chk((att.drift_mask & BVM_AUDIT_DRIFT_POST) != 0, "post drift");

  bvm_audit_snapshot_t dwal = snap; dwal.wal_root_local[31] ^= 0x80;
  bvm_auditor_evaluate(&dwal, sk, &att);
  chk((att.drift_mask & BVM_AUDIT_DRIFT_WAL_ROOT) != 0, "wal root drift");

  att.sig[0] ^= 0x01;
  chk(bvm_auditor_verify(&att, pk) == BVM_ERR_TAMPERED, "tampered sig rejected");
  return g_fail;
}
