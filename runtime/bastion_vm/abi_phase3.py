"""Phase 3 C11 ABI struct mirrors and ctypes bindings for libbastion_vm."""

import ctypes as C

from .abi import BvmPolicyBundle, BvmRequestCtx, BvmExecResult, load_lib

BVM_ERR_POST_FAILED = -34

BVM_MLKEM768_SEED_BYTES = 64
BVM_MLKEM768_PK_BYTES = 1184
BVM_MLKEM768_SK_BYTES = 2400
BVM_MLKEM768_CT_BYTES = 1088
BVM_MLKEM768_SS_BYTES = 32
BVM_HYBRID_KEM_PK_BYTES = 32 + BVM_MLKEM768_PK_BYTES
BVM_HYBRID_KEM_SK_BYTES = 32 + BVM_MLKEM768_SK_BYTES
BVM_HYBRID_KEM_CT_BYTES = 32 + BVM_MLKEM768_CT_BYTES

BVM_POST_KAT_ALL = 0xFF
BVM_POST_KAT_MLKEM768 = 1 << 7

BVM_CLUSTER_MAX_NODES = 16
BVM_CLUSTER_ID_BYTES = 32
BVM_SMT_MAX_RULES = 32
BVM_SMT_WILDCARD = 0xFFFFFFFF

BVM_DLP_SOURCE_CODE = 1 << 0
BVM_DLP_HIGH_ENTROPY = 1 << 1
BVM_DLP_SQL_DANGEROUS = 1 << 2
BVM_DLP_FINANCIAL = 1 << 3

BVM_ROLLOUT_IDLE = 0
BVM_ROLLOUT_CANARY = 1
BVM_ROLLOUT_PROMOTED = 2
BVM_ROLLOUT_ROLLED_BACK = 3


class BvmPostReport(C.Structure):
    _fields_ = [
        ("passed", C.c_uint32), ("kat_mask", C.c_uint32),
        ("elapsed_us", C.c_uint32), ("binary_digest_ok", C.c_uint32),
        ("binary_sha256", C.c_uint8 * 32), ("signer_pk", C.c_uint8 * 32),
        ("signature", C.c_uint8 * 64),
    ]


class BvmClusterMsg(C.Structure):
    _fields_ = [
        ("magic", C.c_uint8 * 4), ("kind", C.c_uint32),
        ("origin_node", C.c_uint32), ("reserved", C.c_uint32),
        ("seq", C.c_uint64), ("key_id", C.c_uint8 * BVM_CLUSTER_ID_BYTES),
        ("value", C.c_uint64), ("sender_pk", C.c_uint8 * 32),
        ("signature", C.c_uint8 * 64),
    ]


class BvmRolloutCfg(C.Structure):
    _fields_ = [
        ("min_samples", C.c_uint32),
        ("max_deny_rate_delta", C.c_double),
        ("max_p99_us", C.c_double),
        ("trusted_pk", C.c_uint8 * 32),
    ]


class BvmRolloutStats(C.Structure):
    _fields_ = [
        ("state", C.c_uint32), ("canary_pct", C.c_uint32),
        ("stable_total", C.c_uint64), ("stable_denied", C.c_uint64),
        ("canary_total", C.c_uint64), ("canary_denied", C.c_uint64),
        ("canary_p99_us", C.c_double), ("rollback_count", C.c_uint32),
        ("stable_version", C.c_uint64), ("canary_version", C.c_uint64),
    ]


class BvmSmtRule(C.Structure):
    _fields_ = [
        ("tool_id", C.c_uint32), ("role_mask", C.c_uint32),
        ("taint_mask", C.c_uint32), ("verdict", C.c_uint8),
        ("lo_inclusive", C.c_uint8), ("hi_inclusive", C.c_uint8),
        ("reserved", C.c_uint8), ("amount_lo", C.c_double), ("amount_hi", C.c_double),
    ]


class BvmSmtPolicy(C.Structure):
    _fields_ = [
        ("mode", C.c_uint8), ("default_verdict", C.c_uint8),
        ("reserved", C.c_uint16), ("rule_count", C.c_uint32),
        ("rules", BvmSmtRule * BVM_SMT_MAX_RULES),
    ]


class BvmSmtWitness(C.Structure):
    _fields_ = [
        ("present", C.c_uint8), ("verdict_a", C.c_uint8),
        ("verdict_b", C.c_uint8), ("reserved", C.c_uint8),
        ("tool_id", C.c_uint32), ("role_bit", C.c_uint32),
        ("taint_bit", C.c_uint32), ("amount", C.c_double),
    ]


class BvmSmtEquivReport(C.Structure):
    _fields_ = [
        ("equivalent", C.c_uint8), ("reserved", C.c_uint8 * 7),
        ("cells_checked", C.c_uint64), ("witness", BvmSmtWitness),
    ]


class BvmSmtMinReport(C.Structure):
    _fields_ = [
        ("original_count", C.c_uint32), ("redundant_count", C.c_uint32),
        ("is_redundant", C.c_uint8 * BVM_SMT_MAX_RULES),
    ]


class BvmDlpResult(C.Structure):
    _fields_ = [
        ("flags", C.c_uint32), ("blocked", C.c_uint32),
        ("max_entropy", C.c_double), ("match_count", C.c_uint32),
        ("category", C.c_char * 32),
    ]


def bind_phase3(lib=None):
    lib = lib or load_lib()
    lib.bvm_sha3_256.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p]
    lib.bvm_sha3_512.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p]
    lib.bvm_shake128.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
    lib.bvm_shake256.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
    lib.bvm_mlkem768_keygen.argtypes = [C.c_void_p, C.c_void_p]
    lib.bvm_mlkem768_encaps.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p]
    lib.bvm_mlkem768_decaps.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p]
    lib.bvm_hybrid_kem_keygen.argtypes = [C.c_void_p, C.c_void_p]
    lib.bvm_hybrid_kem_encaps.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p]
    lib.bvm_hybrid_kem_decaps.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p]

    lib.bvm_post_binary_digest.argtypes = [C.c_void_p]
    lib.bvm_post_set_fault_inject.argtypes = [C.c_uint32]
    lib.bvm_post_run.argtypes = [C.c_void_p, C.POINTER(BvmPostReport)]
    lib.bvm_post_verify_report.argtypes = [C.POINTER(BvmPostReport), C.c_void_p]

    lib.bvm_cluster_create.argtypes = [C.c_uint32, C.c_void_p]
    lib.bvm_cluster_create.restype = C.c_void_p
    lib.bvm_cluster_destroy.argtypes = [C.c_void_p]
    lib.bvm_cluster_add_peer.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p]
    lib.bvm_cluster_add_spend.argtypes = [C.c_void_p, C.c_char_p, C.c_uint64, C.POINTER(BvmClusterMsg)]
    lib.bvm_cluster_global_spend.argtypes = [C.c_void_p, C.c_char_p]
    lib.bvm_cluster_global_spend.restype = C.c_uint64
    lib.bvm_cluster_revoke_kid.argtypes = [C.c_void_p, C.c_char_p, C.POINTER(BvmClusterMsg)]
    lib.bvm_cluster_is_kid_revoked.argtypes = [C.c_void_p, C.c_char_p]
    lib.bvm_cluster_kill_session.argtypes = [C.c_void_p, C.c_char_p, C.POINTER(BvmClusterMsg)]
    lib.bvm_cluster_is_session_killed.argtypes = [C.c_void_p, C.c_char_p]
    lib.bvm_cluster_apply_msg.argtypes = [C.c_void_p, C.POINTER(BvmClusterMsg)]

    lib.bvm_rollout_create.argtypes = [C.POINTER(BvmPolicyBundle), C.POINTER(BvmRolloutCfg)]
    lib.bvm_rollout_create.restype = C.c_void_p
    lib.bvm_rollout_destroy.argtypes = [C.c_void_p]
    lib.bvm_rollout_start_canary.argtypes = [C.c_void_p, C.POINTER(BvmPolicyBundle), C.c_uint32]
    lib.bvm_rollout_set_pct.argtypes = [C.c_void_p, C.c_uint32]
    lib.bvm_rollout_promote.argtypes = [C.c_void_p]
    lib.bvm_rollout_rollback.argtypes = [C.c_void_p, C.c_void_p]
    lib.bvm_rollout_eval.argtypes = [
        C.c_void_p, C.c_char_p, C.c_char_p, C.POINTER(BvmRequestCtx),
        C.c_uint32, C.c_double, C.c_void_p, C.POINTER(BvmExecResult), C.POINTER(C.c_int),
    ]
    lib.bvm_rollout_stats.argtypes = [C.c_void_p, C.POINTER(BvmRolloutStats)]

    lib.bvm_smt_check_equiv.argtypes = [C.POINTER(BvmSmtPolicy), C.POINTER(BvmSmtPolicy), C.POINTER(BvmSmtEquivReport)]
    lib.bvm_smt_find_redundant.argtypes = [C.POINTER(BvmSmtPolicy), C.POINTER(BvmSmtMinReport)]
    lib.bvm_smt_check_non_escalation.argtypes = [
        C.POINTER(BvmSmtPolicy), C.POINTER(BvmSmtPolicy), C.POINTER(BvmSmtPolicy), C.POINTER(BvmSmtEquivReport),
    ]

    lib.bvm_dlp_shannon_entropy.argtypes = [C.c_char_p, C.c_size_t]
    lib.bvm_dlp_shannon_entropy.restype = C.c_double
    lib.bvm_dlp_classify.argtypes = [C.c_char_p, C.c_size_t, C.c_double, C.POINTER(BvmDlpResult)]
    return lib
