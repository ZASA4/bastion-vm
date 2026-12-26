"""Phase 5 C11 ABI struct mirrors and ctypes bindings for libbastion_vm."""

import ctypes as C

from .abi import BvmExecResult, BvmRequestCtx, load_lib
from .abi_phase3 import BvmSmtMinReport
from .abi_phase4 import BVM_HYBRID_SIG_BYTES, BvmDecimal

BVM_ERR_MCP_RUGPULL = -35
BVM_ERR_QUEUE_FULL = -36
BVM_PACK_PCI_DSS_4 = 1
BVM_PACK_HIPAA = 2
BVM_PACK_DEFENSE_CNSA2 = 3
BVM_PACK_EU_AI_ACT = 4
BVM_METER_TIER_CLOUD = 1
BVM_METER_TIER_LOCAL = 2


class BvmMcpToolDef(C.Structure):
    _fields_ = [
        ("tool_name", C.c_char_p),
        ("description", C.c_char_p),
        ("input_schema_json", C.c_char_p),
    ]


class BvmShmEnvelope(C.Structure):
    _fields_ = [
        ("seq", C.c_uint64),
        ("crc32", C.c_uint32),
        ("len", C.c_uint16),
        ("kind", C.c_uint16),
        ("payload", C.c_uint8 * 240),
    ]


class BvmRaftEntry(C.Structure):
    _fields_ = [
        ("term", C.c_uint64),
        ("index", C.c_uint64),
        ("cmd_type", C.c_uint8),
        ("payload_len", C.c_uint8),
        ("payload", C.c_uint8 * 96),
    ]


class BvmRaftRpc(C.Structure):
    _fields_ = [
        ("rpc_type", C.c_uint8),
        ("from_id", C.c_uint8),
        ("to_id", C.c_uint8),
        ("granted_or_ok", C.c_uint8),
        ("term", C.c_uint64),
        ("prev_log_index", C.c_uint64),
        ("prev_log_term", C.c_uint64),
        ("leader_commit", C.c_uint64),
        ("match_index", C.c_uint64),
        ("has_entry", C.c_uint8),
        ("entry", BvmRaftEntry),
        ("sig", C.c_uint8 * 64),
    ]


class BvmFlightEvent(C.Structure):
    _fields_ = [
        ("seq", C.c_uint64),
        ("ts_ms", C.c_uint64),
        ("taint_level", C.c_uint32),
        ("mtl_violation", C.c_uint32),
        ("policy_hash", C.c_uint8 * 32),
        ("payload_hash", C.c_uint8 * 32),
        ("spiffe_id", C.c_char * 96),
        ("reason", C.c_char * 48),
    ]


class BvmForensicBundle(C.Structure):
    _fields_ = [
        ("event_count", C.c_uint32),
        ("contain_mask", C.c_uint32),
        ("iv", C.c_uint8 * 12),
        ("tag", C.c_uint8 * 16),
        ("hybrid_sig", C.c_uint8 * BVM_HYBRID_SIG_BYTES),
        ("ct_len", C.c_uint32),
        ("ct", C.c_uint8 * (64 * C.sizeof(BvmFlightEvent))),
        ("cef_alert", C.c_char * 256),
    ]


class BvmPackMeta(C.Structure):
    _fields_ = [
        ("pack_id", C.c_uint32),
        ("name", C.c_char * 32),
        ("standard_ref", C.c_char * 48),
        ("require_pq_crypto", C.c_uint8),
        ("require_pii_vault", C.c_uint8),
        ("require_mtls", C.c_uint8),
        ("require_audit_wal", C.c_uint8),
    ]


class BvmMeterRecord(C.Structure):
    _fields_ = [
        ("tenant_id", C.c_char * 64),
        ("tier", C.c_uint32),
        ("input_tokens", C.c_uint64),
        ("output_tokens", C.c_uint64),
        ("actual_cost", BvmDecimal),
        ("cloud_equiv", BvmDecimal),
        ("ts_unix_s", C.c_uint64),
    ]


class BvmMeterStatement(C.Structure):
    _fields_ = [
        ("tenant_id", C.c_char * 64),
        ("record_count", C.c_uint64),
        ("total_input_tokens", C.c_uint64),
        ("total_output_tokens", C.c_uint64),
        ("cloud_calls", C.c_uint64),
        ("local_calls", C.c_uint64),
        ("total_cost", BvmDecimal),
        ("total_cloud_equiv", BvmDecimal),
        ("total_savings", BvmDecimal),
        ("period_start_s", C.c_uint64),
        ("period_end_s", C.c_uint64),
        ("digest", C.c_uint8 * 32),
        ("sig", C.c_uint8 * 64),
    ]


def bind_phase5(lib=None):
    lib = lib or load_lib()
    lib.bvm_ws_accept_key.argtypes = [C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]
    lib.bvm_mcp_pin_create.argtypes = [C.c_void_p]
    lib.bvm_mcp_pin_create.restype = C.c_void_p
    lib.bvm_mcp_pin_destroy.argtypes = [C.c_void_p]
    lib.bvm_mcp_tool_digest.argtypes = [C.POINTER(BvmMcpToolDef), C.c_void_p]
    lib.bvm_mcp_pin_register.argtypes = [C.c_void_p, C.POINTER(BvmMcpToolDef), C.c_void_p]
    lib.bvm_mcp_pin_verify_call.argtypes = [C.c_void_p, C.POINTER(BvmMcpToolDef)]

    lib.bvm_shm_ring_create.argtypes = [C.c_size_t]
    lib.bvm_shm_ring_create.restype = C.c_void_p
    lib.bvm_shm_ring_destroy.argtypes = [C.c_void_p]
    lib.bvm_shm_ring_push.argtypes = [C.c_void_p, C.POINTER(BvmShmEnvelope)]
    lib.bvm_shm_ring_pop.argtypes = [C.c_void_p, C.POINTER(BvmShmEnvelope)]
    lib.bvm_shm_crc32.argtypes = [C.c_void_p, C.c_size_t]
    lib.bvm_shm_crc32.restype = C.c_uint32

    lib.bvm_raft_create.argtypes = [C.c_uint8, C.c_uint8, C.c_void_p, C.c_void_p]
    lib.bvm_raft_create.restype = C.c_void_p
    lib.bvm_raft_destroy.argtypes = [C.c_void_p]
    lib.bvm_raft_start_election.argtypes = [C.c_void_p, C.POINTER(BvmRaftRpc), C.c_size_t, C.POINTER(C.c_size_t)]
    lib.bvm_raft_handle_rpc.argtypes = [C.c_void_p, C.POINTER(BvmRaftRpc), C.POINTER(BvmRaftRpc), C.POINTER(C.c_int)]
    lib.bvm_raft_role.argtypes = [C.c_void_p]
    lib.bvm_raft_role.restype = C.c_uint8

    lib.bvm_fr_create.argtypes = [C.c_void_p, C.c_void_p]
    lib.bvm_fr_create.restype = C.c_void_p
    lib.bvm_fr_destroy.argtypes = [C.c_void_p]
    lib.bvm_fr_record.argtypes = [
        C.c_void_p, C.c_uint64, C.c_uint32, C.c_uint32,
        C.c_void_p, C.c_void_p, C.c_size_t, C.c_char_p, C.c_char_p,
    ]
    lib.bvm_fr_contain_and_seal.argtypes = [C.c_void_p, C.c_char_p, C.c_char_p, C.POINTER(BvmForensicBundle)]
    lib.bvm_fr_verify_and_open.argtypes = [
        C.c_void_p, C.c_void_p, C.c_char_p, C.POINTER(BvmForensicBundle),
        C.POINTER(BvmFlightEvent), C.c_size_t, C.POINTER(C.c_uint32),
    ]

    lib.bvm_tenant_mgr_create.argtypes = [C.c_void_p]
    lib.bvm_tenant_mgr_create.restype = C.c_void_p
    lib.bvm_tenant_mgr_destroy.argtypes = [C.c_void_p]
    lib.bvm_tenant_register.argtypes = [C.c_void_p, C.c_char_p, C.c_char_p, C.c_size_t, C.c_double]
    lib.bvm_tenant_quarantine.argtypes = [C.c_void_p, C.c_char_p, C.c_int]
    lib.bvm_tenant_eval.argtypes = [C.c_void_p, C.c_char_p, C.POINTER(BvmRequestCtx), C.POINTER(BvmExecResult)]

    lib.bvm_pack_get_meta.argtypes = [C.c_uint32, C.POINTER(BvmPackMeta)]
    lib.bvm_pack_verify_conflict_free.argtypes = [C.c_uint32, C.POINTER(BvmSmtMinReport)]
    lib.bvm_pack_get_dsl.argtypes = [C.c_uint32, C.POINTER(C.c_char_p), C.POINTER(C.c_size_t)]

    lib.bvm_hitl_create.argtypes = [C.c_uint32]
    lib.bvm_hitl_create.restype = C.c_void_p
    lib.bvm_hitl_destroy.argtypes = [C.c_void_p]
    lib.bvm_hitl_add_approver.argtypes = [C.c_void_p, C.c_char_p, C.c_void_p, C.c_void_p]
    lib.bvm_hitl_submit.argtypes = [C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64]
    lib.bvm_hitl_approve.argtypes = [C.c_void_p, C.c_uint64, C.c_char_p, C.c_void_p, C.c_void_p, C.c_uint64]
    lib.bvm_hitl_consume.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64]
    lib.bvm_hitl_state.argtypes = [C.c_void_p, C.c_uint64]
    lib.bvm_hitl_state.restype = C.c_uint8

    lib.bvm_meter_create.argtypes = [C.c_void_p]
    lib.bvm_meter_create.restype = C.c_void_p
    lib.bvm_meter_destroy.argtypes = [C.c_void_p]
    lib.bvm_meter_record.argtypes = [C.c_void_p, C.POINTER(BvmMeterRecord)]
    lib.bvm_meter_export_statement.argtypes = [C.c_void_p, C.c_char_p, C.POINTER(BvmMeterStatement)]
    lib.bvm_meter_verify_statement.argtypes = [C.POINTER(BvmMeterStatement), C.c_void_p]
    lib.bvm_meter_format_json.argtypes = [C.POINTER(BvmMeterStatement), C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]
    return lib
