"""Phase 2 C11 ABI struct mirrors and ctypes bindings for libbastion_vm."""

import ctypes as C

from .abi import BvmDiffProof, BvmProgram, BvmRequestCtx

BVM_ERR_SEALED = -28
BVM_ERR_REVOKED = -29
BVM_ERR_TEMPORAL = -30
BVM_ERR_SCHEMA = -31
BVM_ERR_SSRF = -32
BVM_ERR_REPLAY_CONFLICT = -33

BVM_KMS_KID_LEN = 16
BVM_RFC6962_MAX_PROOF = 64
BVM_TEMPORAL_MAX_RULES = 16
BVM_TEMPORAL_NAME_LEN = 32
BVM_TEMPORAL_MAX_TRACE = 16
BVM_TEMPORAL_MAX_HIST = 32
BVM_SCHEMA_MAX_PROPS = 16
BVM_SCHEMA_MAX_CONSTRAINTS = 8
BVM_SCHEMA_MAX_TERMS = 4
BVM_SSRF_MAX_DOMAINS = 16
BVM_SSRF_DOMAIN_LEN = 64
BVM_WIRE_MAX_TOOLS = 8


class BvmShamirShare(C.Structure):
    _fields_ = [("index", C.c_uint8), ("value", C.c_uint8 * 32)]


class BvmRfc6962Proof(C.Structure):
    _fields_ = [
        ("first_size", C.c_uint64), ("second_size", C.c_uint64),
        ("node_count", C.c_uint32), ("nodes", (C.c_uint8 * 32) * BVM_RFC6962_MAX_PROOF),
    ]


class BvmRegulatorBundle(C.Structure):
    _fields_ = [
        ("first_size", C.c_uint64), ("second_size", C.c_uint64),
        ("first_root", C.c_uint8 * 32), ("second_root", C.c_uint8 * 32),
        ("consistency", BvmRfc6962Proof),
        ("signer_pk", C.c_uint8 * 32), ("signature", C.c_uint8 * 64),
    ]


class BvmWalStats(C.Structure):
    _fields_ = [
        ("recovered_count", C.c_uint64), ("truncated_tail_bytes", C.c_uint64),
        ("head_chain_hash", C.c_uint8 * 32), ("merkle_root", C.c_uint8 * 32),
    ]


class BvmTemporalRule(C.Structure):
    _fields_ = [
        ("kind", C.c_uint8), ("active", C.c_uint8), ("max_k", C.c_uint16),
        ("window_ms", C.c_uint64),
        ("tool_a", C.c_char * BVM_TEMPORAL_NAME_LEN),
        ("tool_g", C.c_char * BVM_TEMPORAL_NAME_LEN),
        ("tool_b", C.c_char * BVM_TEMPORAL_NAME_LEN),
    ]


class BvmTemporalState(C.Structure):
    _fields_ = [
        ("seen_b", C.c_uint8), ("guard_ok", C.c_uint8),
        ("hist_head", C.c_uint16), ("hist_count", C.c_uint16),
        ("last_b_ms", C.c_uint64), ("hist_ms", C.c_uint64 * BVM_TEMPORAL_MAX_HIST),
    ]


class BvmTemporalEngine(C.Structure):
    _fields_ = [
        ("rule_count", C.c_uint32),
        ("rules", BvmTemporalRule * BVM_TEMPORAL_MAX_RULES),
        ("states", BvmTemporalState * BVM_TEMPORAL_MAX_RULES),
    ]


class BvmTemporalTrace(C.Structure):
    _fields_ = [
        ("found", C.c_uint8), ("violated_rule", C.c_uint32), ("step_count", C.c_uint32),
        ("steps", (C.c_char * BVM_TEMPORAL_NAME_LEN) * BVM_TEMPORAL_MAX_TRACE),
    ]


class BvmTemporalEdge(C.Structure):
    _fields_ = [("from_tool", C.c_char_p), ("to_tool", C.c_char_p)]


class BvmHierarchy(C.Structure):
    _fields_ = [("has_tier", C.c_uint8 * 3), ("tiers", BvmProgram * 3)]


class BvmHierarchyResult(C.Structure):
    _fields_ = [
        ("effective_verdict", C.c_uint8), ("tier_verdicts", C.c_uint8 * 3),
        ("deciding_tier", C.c_uint8), ("total_fuel_used", C.c_uint32),
    ]


class BvmSchemaProp(C.Structure):
    _fields_ = [
        ("name", C.c_char * 48), ("type", C.c_uint8), ("required", C.c_uint8),
        ("has_min", C.c_uint8), ("has_max", C.c_uint8),
        ("has_min_len", C.c_uint8), ("has_max_len", C.c_uint8),
        ("array_item_type", C.c_uint8), ("reserved", C.c_uint8),
        ("min_val", C.c_double), ("max_val", C.c_double),
        ("min_len", C.c_uint32), ("max_len", C.c_uint32),
        ("enum_csv", C.c_char * 128),
    ]


class BvmLinearTerm(C.Structure):
    _fields_ = [("field", C.c_char * 32), ("coeff", C.c_double)]


class BvmLinearConstraint(C.Structure):
    _fields_ = [
        ("term_count", C.c_uint8), ("is_product", C.c_uint8),
        ("reserved", C.c_uint8 * 6),
        ("terms", BvmLinearTerm * BVM_SCHEMA_MAX_TERMS),
        ("max_value", C.c_double),
    ]


class BvmSchema(C.Structure):
    _fields_ = [
        ("additional_properties_allowed", C.c_uint8),
        ("prop_count", C.c_uint8), ("constraint_count", C.c_uint8), ("reserved", C.c_uint8),
        ("props", BvmSchemaProp * BVM_SCHEMA_MAX_PROPS),
        ("constraints", BvmLinearConstraint * BVM_SCHEMA_MAX_CONSTRAINTS),
    ]


class BvmSsrfPolicy(C.Structure):
    _fields_ = [
        ("require_https", C.c_uint8), ("allowlist_mode", C.c_uint8),
        ("deny_count", C.c_uint8), ("allow_count", C.c_uint8),
        ("deny_domains", (C.c_char * BVM_SSRF_DOMAIN_LEN) * BVM_SSRF_MAX_DOMAINS),
        ("allow_domains", (C.c_char * BVM_SSRF_DOMAIN_LEN) * BVM_SSRF_MAX_DOMAINS),
    ]


class BvmWireParsed(C.Structure):
    _fields_ = [
        ("provider", C.c_uint8), ("is_stream", C.c_uint8),
        ("tool_count", C.c_uint8), ("reserved", C.c_uint8),
        ("model", C.c_char * 64), ("tenant_id", C.c_char * 32),
        ("idempotency_key", C.c_char * 64), ("rpc_method", C.c_char * 48),
        ("prompt", C.c_char * 1024), ("prompt_len", C.c_size_t),
        ("tool_names", (C.c_char * 48) * BVM_WIRE_MAX_TOOLS),
        ("tool_args", (C.c_char * 256) * BVM_WIRE_MAX_TOOLS),
    ]


class BvmSiemEvent(C.Structure):
    _fields_ = [
        ("timestamp_epoch", C.c_uint64), ("severity", C.c_uint8),
        ("verdict", C.c_uint8), ("reserved", C.c_uint8 * 6),
        ("tenant", C.c_char * 48), ("event_id", C.c_char * 48),
        ("rule", C.c_char * 64), ("tool", C.c_char * 48),
        ("message", C.c_char * 256),
    ]


def bind_phase2_abi(lib):
    """Attach ctypes argtypes/restype for all Phase 2 native C11 symbols."""
    lib.bvm_x25519_pubkey.argtypes = [C.c_void_p, C.c_void_p]
    lib.bvm_x25519_pubkey.restype = C.c_int32
    lib.bvm_x25519_scalarmult.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p]
    lib.bvm_x25519_scalarmult.restype = C.c_int32
    lib.bvm_ed25519_verify_batch.argtypes = [
        C.POINTER(C.c_void_p), C.POINTER(C.c_size_t),
        C.POINTER(C.c_void_p), C.POINTER(C.c_void_p), C.c_size_t,
    ]
    lib.bvm_ed25519_verify_batch.restype = C.c_int32

    lib.bvm_stream_vault_create.argtypes = [C.c_void_p, C.c_char_p]
    lib.bvm_stream_vault_create.restype = C.c_void_p
    lib.bvm_stream_vault_destroy.argtypes = [C.c_void_p]
    lib.bvm_stream_vault_redact_chunk.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]
    lib.bvm_stream_vault_redact_flush.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]
    lib.bvm_stream_vault_restore_chunk.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]
    lib.bvm_stream_vault_restore_flush.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]

    lib.bvm_hkdf_extract.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.c_void_p]
    lib.bvm_hkdf_expand.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
    lib.bvm_shamir_split.argtypes = [C.c_void_p, C.c_uint8, C.c_uint8, C.c_void_p, C.POINTER(BvmShamirShare)]
    lib.bvm_shamir_combine.argtypes = [C.POINTER(BvmShamirShare), C.c_uint8, C.c_void_p]
    lib.bvm_kms_create.restype = C.c_void_p
    lib.bvm_kms_destroy.argtypes = [C.c_void_p]
    lib.bvm_kms_init_shamir.argtypes = [C.c_void_p, C.c_void_p, C.c_uint8, C.c_uint8, C.c_void_p, C.POINTER(BvmShamirShare)]
    lib.bvm_kms_is_sealed.argtypes = [C.c_void_p]
    lib.bvm_kms_seal.argtypes = [C.c_void_p]
    lib.bvm_kms_unseal_share.argtypes = [C.c_void_p, C.POINTER(BvmShamirShare)]
    lib.bvm_kms_rotate.argtypes = [C.c_void_p, C.c_char_p]
    lib.bvm_kms_revoke.argtypes = [C.c_void_p, C.c_char_p]
    lib.bvm_kms_active_kid.argtypes = [C.c_void_p, C.c_char_p]
    lib.bvm_kms_derive_key.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t, C.c_void_p]
    lib.bvm_kms_sign.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t, C.c_char_p, C.c_void_p]
    lib.bvm_kms_verify.argtypes = [C.c_void_p, C.c_char_p, C.c_void_p, C.c_size_t, C.c_void_p]

    lib.bvm_merkle_root_rfc6962.argtypes = [C.c_void_p, C.c_uint64, C.c_void_p]
    lib.bvm_merkle_prove_consistency.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64, C.POINTER(BvmRfc6962Proof)]
    lib.bvm_merkle_verify_consistency.argtypes = [C.c_void_p, C.c_void_p, C.POINTER(BvmRfc6962Proof)]
    lib.bvm_wal_open.argtypes = [C.c_char_p, C.c_void_p]
    lib.bvm_wal_open.restype = C.c_void_p
    lib.bvm_wal_close.argtypes = [C.c_void_p]
    lib.bvm_wal_append.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_uint64), C.c_void_p]
    lib.bvm_wal_recover.argtypes = [C.c_void_p, C.POINTER(BvmWalStats)]
    lib.bvm_wal_export_bundle.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64, C.c_void_p, C.POINTER(BvmRegulatorBundle)]
    lib.bvm_wal_verify_bundle.argtypes = [C.POINTER(BvmRegulatorBundle), C.c_void_p]

    lib.bvm_temporal_init.argtypes = [C.POINTER(BvmTemporalEngine)]
    lib.bvm_temporal_add_never_after.argtypes = [C.POINTER(BvmTemporalEngine), C.c_char_p, C.c_char_p, C.c_uint64]
    lib.bvm_temporal_add_require_between.argtypes = [C.POINTER(BvmTemporalEngine), C.c_char_p, C.c_char_p, C.c_char_p, C.c_uint64]
    lib.bvm_temporal_add_rate_window.argtypes = [C.POINTER(BvmTemporalEngine), C.c_char_p, C.c_uint16, C.c_uint64]
    lib.bvm_temporal_step.argtypes = [C.POINTER(BvmTemporalEngine), C.c_char_p, C.c_uint64, C.POINTER(C.c_uint32)]
    lib.bvm_temporal_find_counterexample.argtypes = [C.POINTER(BvmTemporalEngine), C.POINTER(BvmTemporalEdge), C.c_size_t, C.c_char_p, C.POINTER(BvmTemporalTrace)]

    lib.bvm_hierarchy_init.argtypes = [C.POINTER(BvmHierarchy)]
    lib.bvm_hierarchy_set_tier.argtypes = [C.POINTER(BvmHierarchy), C.c_uint8, C.POINTER(BvmProgram)]
    lib.bvm_hierarchy_eval.argtypes = [C.POINTER(BvmHierarchy), C.POINTER(BvmRequestCtx), C.c_uint32, C.POINTER(BvmHierarchyResult)]
    lib.bvm_hierarchy_verify_monotonic.argtypes = [C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.POINTER(BvmDiffProof)]

    lib.bvm_schema_init.argtypes = [C.POINTER(BvmSchema), C.c_int]
    lib.bvm_schema_add_prop.argtypes = [C.POINTER(BvmSchema), C.POINTER(BvmSchemaProp)]
    lib.bvm_schema_add_linear.argtypes = [C.POINTER(BvmSchema), C.POINTER(BvmLinearConstraint)]
    lib.bvm_schema_validate.argtypes = [C.POINTER(BvmSchema), C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t]

    lib.bvm_ssrf_policy_init.argtypes = [C.POINTER(BvmSsrfPolicy), C.c_int]
    lib.bvm_ssrf_add_deny_domain.argtypes = [C.POINTER(BvmSsrfPolicy), C.c_char_p]
    lib.bvm_ssrf_add_allow_domain.argtypes = [C.POINTER(BvmSsrfPolicy), C.c_char_p]
    lib.bvm_ssrf_check.argtypes = [C.POINTER(BvmSsrfPolicy), C.c_char_p, C.c_size_t]

    lib.bvm_wire_parse.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(BvmWireParsed)]

    lib.bvm_cache_create.argtypes = [C.c_void_p, C.c_void_p]
    lib.bvm_cache_create.restype = C.c_void_p
    lib.bvm_cache_destroy.argtypes = [C.c_void_p]
    lib.bvm_cache_set_policy_hash.argtypes = [C.c_void_p, C.c_void_p]
    lib.bvm_idemp_check.argtypes = [C.c_void_p, C.c_char_p, C.c_char_p, C.c_void_p, C.c_size_t, C.c_uint64, C.POINTER(C.c_uint8), C.POINTER(C.c_uint8)]
    lib.bvm_idemp_commit.argtypes = [C.c_void_p, C.c_char_p, C.c_char_p, C.c_void_p, C.c_size_t, C.c_uint64, C.c_uint64, C.c_uint8]
    lib.bvm_resp_cache_put.argtypes = [C.c_void_p, C.c_char_p, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.c_uint64, C.c_uint64]
    lib.bvm_resp_cache_get.argtypes = [C.c_void_p, C.c_char_p, C.c_void_p, C.c_size_t, C.c_uint64, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]

    lib.bvm_siem_format_cef_rfc5424.argtypes = [C.POINTER(BvmSiemEvent), C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]
    lib.bvm_siem_format_otlp_json.argtypes = [C.POINTER(BvmSiemEvent), C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]
    lib.bvm_siem_sign_webhook.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p]
    return lib
