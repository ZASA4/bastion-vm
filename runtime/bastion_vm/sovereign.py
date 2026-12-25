"""High-level Python wrappers for Phase 3 Sovereign subsystems."""

import ctypes as C

from .abi import BVM_OK, BvmRequestCtx, BvmExecResult
from .abi_phase3 import (
    BVM_HYBRID_KEM_CT_BYTES,
    BVM_HYBRID_KEM_PK_BYTES,
    BVM_HYBRID_KEM_SK_BYTES,
    BVM_MLKEM768_CT_BYTES,
    BVM_MLKEM768_PK_BYTES,
    BVM_MLKEM768_SK_BYTES,
    BVM_SMT_WILDCARD,
    BvmClusterMsg,
    BvmDlpResult,
    BvmPostReport,
    BvmRolloutCfg,
    BvmRolloutStats,
    BvmSmtEquivReport,
    BvmSmtMinReport,
    BvmSmtPolicy,
    BvmSmtRule,
    bind_phase3,
)

_LIB3 = None


def _lib():
    global _LIB3
    if _LIB3 is None:
        _LIB3 = bind_phase3()
    return _LIB3


class PQC:
    @staticmethod
    def sha3_256(data: bytes) -> bytes:
        out = (C.c_uint8 * 32)()
        rc = _lib().bvm_sha3_256(data, len(data), out)
        if rc != BVM_OK:
            raise RuntimeError(f"sha3_256 failed: {rc}")
        return bytes(out)

    @staticmethod
    def mlkem768_keygen() -> tuple[bytes, bytes]:
        pk = (C.c_uint8 * BVM_MLKEM768_PK_BYTES)()
        sk = (C.c_uint8 * BVM_MLKEM768_SK_BYTES)()
        rc = _lib().bvm_mlkem768_keygen(pk, sk)
        if rc != BVM_OK:
            raise RuntimeError(f"mlkem768_keygen failed: {rc}")
        return bytes(pk), bytes(sk)

    @staticmethod
    def mlkem768_encaps(pk: bytes) -> tuple[bytes, bytes]:
        ct = (C.c_uint8 * BVM_MLKEM768_CT_BYTES)()
        ss = (C.c_uint8 * 32)()
        rc = _lib().bvm_mlkem768_encaps(pk, ct, ss)
        if rc != BVM_OK:
            raise RuntimeError(f"mlkem768_encaps failed: {rc}")
        return bytes(ct), bytes(ss)

    @staticmethod
    def mlkem768_decaps(ct: bytes, sk: bytes) -> bytes:
        ss = (C.c_uint8 * 32)()
        rc = _lib().bvm_mlkem768_decaps(ct, sk, ss)
        if rc != BVM_OK:
            raise RuntimeError(f"mlkem768_decaps failed: {rc}")
        return bytes(ss)

    @staticmethod
    def hybrid_keygen() -> tuple[bytes, bytes]:
        pk = (C.c_uint8 * BVM_HYBRID_KEM_PK_BYTES)()
        sk = (C.c_uint8 * BVM_HYBRID_KEM_SK_BYTES)()
        rc = _lib().bvm_hybrid_kem_keygen(pk, sk)
        if rc != BVM_OK:
            raise RuntimeError(f"hybrid_keygen failed: {rc}")
        return bytes(pk), bytes(sk)

    @staticmethod
    def hybrid_encaps(pk: bytes) -> tuple[bytes, bytes]:
        ct = (C.c_uint8 * BVM_HYBRID_KEM_CT_BYTES)()
        ss = (C.c_uint8 * 32)()
        rc = _lib().bvm_hybrid_kem_encaps(pk, ct, ss)
        if rc != BVM_OK:
            raise RuntimeError(f"hybrid_encaps failed: {rc}")
        return bytes(ct), bytes(ss)

    @staticmethod
    def hybrid_decaps(ct: bytes, sk: bytes, pk: bytes) -> bytes:
        ss = (C.c_uint8 * 32)()
        rc = _lib().bvm_hybrid_kem_decaps(ct, sk, pk, ss)
        if rc != BVM_OK:
            raise RuntimeError(f"hybrid_decaps failed: {rc}")
        return bytes(ss)


class StartupPOST:
    @staticmethod
    def run(signer_sk: bytes | None = None) -> tuple[int, dict]:
        rep = BvmPostReport()
        rc = _lib().bvm_post_run(signer_sk, C.byref(rep))
        return rc, {
            "passed": bool(rep.passed),
            "kat_mask": int(rep.kat_mask),
            "elapsed_us": int(rep.elapsed_us),
            "binary_digest_ok": bool(rep.binary_digest_ok),
            "binary_sha256": bytes(rep.binary_sha256).hex(),
            "report": rep,
        }

    @staticmethod
    def verify_report(report: BvmPostReport, trusted_pk: bytes) -> bool:
        return _lib().bvm_post_verify_report(C.byref(report), trusted_pk) == BVM_OK

    @staticmethod
    def set_fault_inject(mask: int) -> None:
        _lib().bvm_post_set_fault_inject(int(mask))


class ClusterCRDT:
    def __init__(self, node_id: int, ed25519_sk: bytes):
        self._ptr = _lib().bvm_cluster_create(int(node_id), ed25519_sk)
        if not self._ptr:
            raise RuntimeError("bvm_cluster_create failed")

    def close(self) -> None:
        if self._ptr:
            _lib().bvm_cluster_destroy(self._ptr)
            self._ptr = None

    def __del__(self):
        self.close()

    def add_peer(self, peer_id: int, peer_pk: bytes) -> int:
        return _lib().bvm_cluster_add_peer(self._ptr, int(peer_id), peer_pk)

    def add_spend(self, tenant: str, delta_micros: int) -> BvmClusterMsg:
        msg = BvmClusterMsg()
        rc = _lib().bvm_cluster_add_spend(self._ptr, tenant.encode(), int(delta_micros), C.byref(msg))
        if rc != BVM_OK:
            raise RuntimeError(f"add_spend failed: {rc}")
        return msg

    def global_spend(self, tenant: str) -> int:
        return int(_lib().bvm_cluster_global_spend(self._ptr, tenant.encode()))

    def revoke_kid(self, kid: str) -> BvmClusterMsg:
        msg = BvmClusterMsg()
        _lib().bvm_cluster_revoke_kid(self._ptr, kid.encode(), C.byref(msg))
        return msg

    def is_kid_revoked(self, kid: str) -> bool:
        return bool(_lib().bvm_cluster_is_kid_revoked(self._ptr, kid.encode()))

    def kill_session(self, session_id: str) -> BvmClusterMsg:
        msg = BvmClusterMsg()
        _lib().bvm_cluster_kill_session(self._ptr, session_id.encode(), C.byref(msg))
        return msg

    def is_session_killed(self, session_id: str) -> bool:
        return bool(_lib().bvm_cluster_is_session_killed(self._ptr, session_id.encode()))

    def apply_msg(self, msg: BvmClusterMsg) -> int:
        return int(_lib().bvm_cluster_apply_msg(self._ptr, C.byref(msg)))


class CanaryRollout:
    def __init__(self, stable_bundle, trusted_pk: bytes, min_samples: int = 10,
                 max_deny_delta: float = 0.25, max_p99_us: float = 500.0):
        cfg = BvmRolloutCfg(min_samples=min_samples, max_deny_rate_delta=max_deny_delta, max_p99_us=max_p99_us)
        C.memmove(cfg.trusted_pk, trusted_pk, 32)
        self._ptr = _lib().bvm_rollout_create(C.byref(stable_bundle), C.byref(cfg))
        if not self._ptr:
            raise RuntimeError("bvm_rollout_create failed")

    def close(self) -> None:
        if self._ptr:
            _lib().bvm_rollout_destroy(self._ptr)
            self._ptr = None

    def __del__(self):
        self.close()

    def start_canary(self, candidate_bundle, pct: int) -> int:
        return int(_lib().bvm_rollout_start_canary(self._ptr, C.byref(candidate_bundle), int(pct)))

    def eval(self, tenant: str, req_id: str, ctx: BvmRequestCtx, latency_us: float = 5.0) -> tuple[int, int, bool]:
        res = BvmExecResult()
        used = C.c_int(0)
        rc = _lib().bvm_rollout_eval(self._ptr, tenant.encode(), req_id.encode(), C.byref(ctx),
                                     256, float(latency_us), None, C.byref(res), C.byref(used))
        return int(rc), int(res.verdict), bool(used.value)

    def stats(self) -> BvmRolloutStats:
        st = BvmRolloutStats()
        _lib().bvm_rollout_stats(self._ptr, C.byref(st))
        return st


class SMTPolytopeProver:
    @staticmethod
    def make_policy(rules: list[tuple], default_verdict: int = 0, mode: int = 0) -> BvmSmtPolicy:
        p = BvmSmtPolicy(mode=mode, default_verdict=default_verdict, rule_count=len(rules))
        for i, (tool, rmask, tmask, lo, hi, verdict) in enumerate(rules):
            p.rules[i] = BvmSmtRule(
                tool_id=tool, role_mask=rmask, taint_mask=tmask,
                verdict=verdict, lo_inclusive=1, hi_inclusive=1,
                amount_lo=float(lo), amount_hi=float(hi),
            )
        return p

    @staticmethod
    def check_equiv(pol_a: BvmSmtPolicy, pol_b: BvmSmtPolicy) -> tuple[bool, int, BvmSmtEquivReport]:
        rep = BvmSmtEquivReport()
        _lib().bvm_smt_check_equiv(C.byref(pol_a), C.byref(pol_b), C.byref(rep))
        return bool(rep.equivalent), int(rep.cells_checked), rep

    @staticmethod
    def find_redundant(pol: BvmSmtPolicy) -> list[int]:
        mr = BvmSmtMinReport()
        _lib().bvm_smt_find_redundant(C.byref(pol), C.byref(mr))
        return [i for i in range(mr.original_count) if mr.is_redundant[i]]

    @staticmethod
    def check_non_escalation(org: BvmSmtPolicy, dept: BvmSmtPolicy, agent: BvmSmtPolicy) -> bool:
        rep = BvmSmtEquivReport()
        _lib().bvm_smt_check_non_escalation(C.byref(org), C.byref(dept), C.byref(agent), C.byref(rep))
        return bool(rep.equivalent)


class DLPClassifier:
    @staticmethod
    def shannon_entropy(token: str) -> float:
        raw = token.encode("utf-8")
        return float(_lib().bvm_dlp_shannon_entropy(raw, len(raw)))

    @staticmethod
    def classify(text: str, entropy_threshold: float = 4.5) -> dict:
        raw = text.encode("utf-8")
        res = BvmDlpResult()
        _lib().bvm_dlp_classify(raw, len(raw), float(entropy_threshold), C.byref(res))
        return {
            "flags": int(res.flags),
            "blocked": bool(res.blocked),
            "max_entropy": float(res.max_entropy),
            "match_count": int(res.match_count),
            "category": res.category.decode("utf-8", errors="ignore"),
        }


__all__ = [
    "BVM_SMT_WILDCARD", "PQC", "StartupPOST", "ClusterCRDT",
    "CanaryRollout", "SMTPolytopeProver", "DLPClassifier",
]
