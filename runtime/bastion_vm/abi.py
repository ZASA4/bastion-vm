"""Typed ctypes loader and C11 ABI struct mirrors for libbastion_vm."""

import ctypes as C
import os
import platform
from pathlib import Path

BVM_OK = 0; BVM_ERR_FUEL_EXHAUSTED = -5; BVM_ERR_POLICY_DENY = -7
BVM_ERR_REQUIRE_APPROVAL = -8; BVM_ERR_DOWNGRADE = -9; BVM_ERR_TAINT_VIOLATION = -11
BVM_ERR_INJECTION = -12; BVM_ERR_CAP_DENIED = -13; BVM_ERR_QUORUM_FAIL = -14
BVM_ERR_KILL_EXFIL = -16; BVM_ERR_PATH_JAIL = -18; BVM_ERR_TAMPERED = -21
BVM_ERR_RATE_LIMIT = -22; BVM_ERR_BUDGET_EXCEEDED = -23; BVM_ERR_LOOP_DETECTED = -24
BVM_ERR_ANOMALY = -25; BVM_ERR_LICENSE = -26

BVM_VERDICT_ALLOW = 0
BVM_VERDICT_DENY = 1
BVM_VERDICT_REQUIRE_APPROVAL = 2
BVM_MAX_INSNS = 512
BVM_STR_POOL_BYTES = 4096
BVM_CAP_MAX_CAVEATS = 8
BVM_QUORUM_MAX_SIGNERS = 16
BVM_MERKLE_MAX_DEPTH = 20


class BvmInsn(C.Structure):
    _fields_ = [
        ("op", C.c_uint8), ("dst", C.c_uint8), ("a", C.c_uint8), ("b", C.c_uint8),
        ("imm", C.c_int64),
    ]


class BvmProgram(C.Structure):
    _fields_ = [
        ("magic", C.c_uint32), ("version", C.c_uint16), ("rule_count", C.c_uint16),
        ("code_len", C.c_uint32), ("str_used", C.c_uint32),
        ("code", BvmInsn * BVM_MAX_INSNS), ("str_pool", C.c_char * BVM_STR_POOL_BYTES),
    ]


class BvmRequestCtx(C.Structure):
    _fields_ = [
        ("tool", C.c_char_p), ("role", C.c_char_p), ("path", C.c_char_p),
        ("amount", C.c_double), ("taint_level", C.c_uint32),
    ]


class BvmExecResult(C.Structure):
    _fields_ = [
        ("verdict", C.c_uint8), ("fuel_used", C.c_uint32), ("matched_rule", C.c_uint32),
    ]


class BvmPolicyBundle(C.Structure):
    _fields_ = [
        ("magic", C.c_uint32), ("reserved", C.c_uint32),
        ("bundle_version", C.c_uint64), ("issued_epoch", C.c_uint64),
        ("tenant_id", C.c_char * 32), ("program", BvmProgram),
        ("digest", C.c_uint8 * 32), ("signer_pk", C.c_uint8 * 32),
        ("signature", C.c_uint8 * 64),
    ]


class BvmCounterexample(C.Structure):
    _fields_ = [
        ("present", C.c_uint8), ("verdict_a", C.c_uint8),
        ("verdict_b", C.c_uint8), ("reserved", C.c_uint8),
        ("taint_level", C.c_uint32), ("amount", C.c_double),
        ("tool", C.c_char * 64), ("role", C.c_char * 64), ("path", C.c_char * 96),
    ]


class BvmProofReport(C.Structure):
    _fields_ = [
        ("rule_count", C.c_uint32), ("conflict_count", C.c_uint32),
        ("shadowed_count", C.c_uint32), ("witnesses_checked", C.c_uint32),
        ("first_conflict_a", C.c_uint32), ("first_conflict_b", C.c_uint32),
        ("first_shadowed", C.c_uint32), ("conflict_witness", BvmCounterexample),
    ]


class BvmDiffProof(C.Structure):
    _fields_ = [
        ("relation", C.c_uint8), ("witnesses_checked", C.c_uint32),
        ("widened_count", C.c_uint32), ("tightened_count", C.c_uint32),
        ("counterexample", BvmCounterexample),
    ]


class BvmInjResult(C.Structure):
    _fields_ = [
        ("action", C.c_uint8), ("reserved", C.c_uint8 * 3),
        ("score", C.c_uint32), ("flags", C.c_uint32),
    ]


class BvmCapCaveat(C.Structure):
    _fields_ = [
        ("agent_id", C.c_char * 32), ("allowed_tools", C.c_char * 128),
        ("path_prefix", C.c_char * 96), ("max_usd", C.c_double),
        ("expiry_epoch", C.c_uint64), ("no_network", C.c_uint8),
        ("reserved", C.c_uint8 * 7),
    ]


class BvmCapToken(C.Structure):
    _fields_ = [
        ("magic", C.c_uint32), ("caveat_count", C.c_uint32),
        ("root_mac", C.c_uint8 * 32), ("root_sig", C.c_uint8 * 64),
        ("chain_mac", C.c_uint8 * 32), ("caveats", BvmCapCaveat * BVM_CAP_MAX_CAVEATS),
    ]


class BvmCapRequest(C.Structure):
    _fields_ = [
        ("agent_id", C.c_char_p), ("tool", C.c_char_p), ("path", C.c_char_p),
        ("usd_amount", C.c_double), ("now_epoch", C.c_uint64),
        ("uses_network", C.c_uint8),
    ]


class BvmQuorumPolicy(C.Structure):
    _fields_ = [
        ("threshold_m", C.c_uint32), ("signer_count_n", C.c_uint32),
        ("signer_pks", (C.c_uint8 * 32) * BVM_QUORUM_MAX_SIGNERS),
    ]


class BvmQuorumProposal(C.Structure):
    _fields_ = [
        ("action_sha256", C.c_uint8 * 32), ("nonce", C.c_uint64),
        ("expiry_epoch", C.c_uint64),
    ]


class BvmQuorumSig(C.Structure):
    _fields_ = [("signer_pk", C.c_uint8 * 32), ("signature", C.c_uint8 * 64)]


class BvmLedgerReceipt(C.Structure):
    _fields_ = [
        ("entry_count", C.c_uint64), ("merkle_root", C.c_uint8 * 32),
        ("head_chain_hash", C.c_uint8 * 32), ("signer_pk", C.c_uint8 * 32),
        ("signature", C.c_uint8 * 64),
    ]


class BvmMerkleProof(C.Structure):
    _fields_ = [
        ("leaf_index", C.c_uint32), ("depth", C.c_uint32),
        ("leaf_hash", C.c_uint8 * 32),
        ("siblings", (C.c_uint8 * 32) * BVM_MERKLE_MAX_DEPTH),
        ("is_right", C.c_uint8 * BVM_MERKLE_MAX_DEPTH),
    ]


class BvmBudgetPolicy(C.Structure):
    _fields_ = [
        ("max_usd", C.c_double), ("max_tokens", C.c_uint64),
        ("max_req_per_window", C.c_uint32), ("window_sec", C.c_uint64),
    ]


class BvmAnomalyResult(C.Structure):
    _fields_ = [
        ("state", C.c_uint8), ("reserved", C.c_uint8 * 7),
        ("z_score", C.c_double), ("mean", C.c_double), ("stddev", C.c_double),
    ]


class BvmShadowStats(C.Structure):
    _fields_ = [
        ("total_evals", C.c_uint64), ("agreed", C.c_uint64),
        ("would_block", C.c_uint64), ("would_allow", C.c_uint64),
        ("would_require_approval", C.c_uint64),
    ]


class BvmShadowEvalOut(C.Structure):
    _fields_ = [
        ("enforce_verdict", C.c_uint8), ("shadow_verdict", C.c_uint8),
        ("diverged", C.c_uint8), ("reserved", C.c_uint8),
        ("enforce_fuel", C.c_uint32), ("shadow_fuel", C.c_uint32),
    ]


class BvmLicensePayload(C.Structure):
    _fields_ = [
        ("magic", C.c_uint32), ("tier", C.c_uint32),
        ("max_tenants", C.c_uint32), ("feature_mask", C.c_uint32),
        ("issued_epoch", C.c_uint64), ("expiry_epoch", C.c_uint64),
        ("licensee", C.c_char * 64),
    ]


class BvmLicenseKey(C.Structure):
    _fields_ = [
        ("payload", BvmLicensePayload), ("signer_pk", C.c_uint8 * 32),
        ("signature", C.c_uint8 * 64),
    ]


class BvmSandboxCfg(C.Structure):
    _fields_ = [
        ("cwd", C.c_char_p), ("timeout_ms", C.c_uint32),
        ("cpu_limit_sec", C.c_uint32), ("fsize_limit_bytes", C.c_uint64),
    ]


class BvmSandboxResult(C.Structure):
    _fields_ = [
        ("exit_code", C.c_int32), ("timed_out", C.c_uint8),
        ("reserved", C.c_uint8 * 3), ("stdout_len", C.c_size_t),
    ]


_LIB = None


def load_lib() -> C.CDLL:
    global _LIB
    if _LIB is not None:
        return _LIB
    ext = "dylib" if platform.system() == "Darwin" else "so"
    env_path = os.environ.get("BASTION_VM_LIB")
    repo_root = Path(__file__).resolve().parents[2]
    candidates = ([Path(env_path)] if env_path else []) + [
        repo_root / "build" / f"libbastion_vm.{ext}",
        Path(f"libbastion_vm.{ext}"),
    ]
    for path in candidates:
        if path.exists():
            lib = C.CDLL(str(path))
            lib.bvm_version.restype = C.c_char_p
            lib.bvm_status_str.argtypes = [C.c_int32]
            lib.bvm_status_str.restype = C.c_char_p
            lib.bvm_abi_version.restype = C.c_uint32
            lib.bvm_platform_caps.restype = C.c_uint32
            _LIB = lib
            return lib
    raise RuntimeError(f"libbastion_vm.{ext} not found; run make release")


def version() -> str:
    return load_lib().bvm_version().decode("utf-8")


def status_str(code: int) -> str:
    return load_lib().bvm_status_str(int(code)).decode("utf-8")
