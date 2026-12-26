"""Phase 4 C11 ABI struct mirrors and ctypes bindings for libbastion_vm."""

import ctypes as C

from .abi import BvmExecResult, BvmProgram, BvmRequestCtx, load_lib

BVM_MLDSA65_PK_BYTES = 1952
BVM_MLDSA65_SK_BYTES = 4032
BVM_MLDSA65_SIG_BYTES = 3309
BVM_HYBRID_SIG_PK_BYTES = 32 + BVM_MLDSA65_PK_BYTES
BVM_HYBRID_SIG_SK_BYTES = 64 + BVM_MLDSA65_SK_BYTES
BVM_HYBRID_SIG_BYTES = 64 + BVM_MLDSA65_SIG_BYTES
BVM_AUTH_ALG_HS256 = 1
BVM_AUTH_ALG_EDDSA = 2


class BvmDecimal(C.Structure):
    _fields_ = [("hi", C.c_int64), ("lo", C.c_uint64)]


class BvmKmsEnvelope(C.Structure):
    _fields_ = [
        ("key_version", C.c_uint32),
        ("kek_iv", C.c_uint8 * 12),
        ("wrapped_dek", C.c_uint8 * 32),
        ("kek_tag", C.c_uint8 * 16),
        ("data_iv", C.c_uint8 * 12),
        ("data_tag", C.c_uint8 * 16),
    ]


class BvmZkCommitment(C.Structure):
    _fields_ = [("point", C.c_uint8 * 32)]


class BvmZkRangeProof(C.Structure):
    _fields_ = [
        ("value_commit", BvmZkCommitment),
        ("max_limit", C.c_uint32),
        ("bit_commits_lo", (C.c_uint8 * 32) * 32),
        ("bit_commits_hi", (C.c_uint8 * 32) * 32),
        ("a_lo", (C.c_uint8 * 64) * 32),
        ("a_hi", (C.c_uint8 * 64) * 32),
        ("sigma_lo", (C.c_uint8 * 128) * 32),
        ("sigma_hi", (C.c_uint8 * 128) * 32),
    ]


class BvmEnclaveBuf(C.Structure):
    _fields_ = [
        ("ptr", C.c_void_p),
        ("len", C.c_size_t),
        ("mapping", C.c_void_p),
        ("map_len", C.c_size_t),
        ("canary_lo", C.c_uint64),
        ("canary_hi", C.c_uint64),
        ("mlocked", C.c_int),
        ("dump_protected", C.c_int),
    ]


class BvmAstResult(C.Structure):
    _fields_ = [
        ("blocked", C.c_uint8),
        ("flags", C.c_uint32),
        ("token_count", C.c_uint32),
        ("stmt_count", C.c_uint32),
        ("reason", C.c_char * 64),
    ]


class BvmI18nResult(C.Structure):
    _fields_ = [
        ("blocked", C.c_uint8),
        ("homoglyph_hits", C.c_uint32),
        ("digit_norm_hits", C.c_uint32),
        ("lang_rule_hits", C.c_uint32),
        ("matched_lang", C.c_char * 8),
    ]


class BvmDeepResult(C.Structure):
    _fields_ = [
        ("secret_found", C.c_uint8),
        ("bomb_guarded", C.c_uint8),
        ("max_depth_seen", C.c_uint32),
        ("decoded_layers", C.c_uint32),
        ("pii_count", C.c_uint32),
    ]


class BvmAuthPolicy(C.Structure):
    _fields_ = [
        ("pinned_alg", C.c_uint32),
        ("verify_key", C.c_void_p),
        ("verify_key_len", C.c_size_t),
        ("expected_iss", C.c_char_p),
        ("expected_aud", C.c_char_p),
        ("revoked_kids", C.c_void_p),
        ("revoked_kid_count", C.c_size_t),
        ("now_unix_s", C.c_uint64),
        ("clock_skew_s", C.c_uint64),
    ]


class BvmAuthClaims(C.Structure):
    _fields_ = [
        ("sub", C.c_char * 128),
        ("iss", C.c_char * 128),
        ("aud", C.c_char * 128),
        ("kid", C.c_char * 64),
        ("tenant_id", C.c_char * 64),
        ("spiffe_id", C.c_char * 192),
        ("exp", C.c_uint64),
        ("nbf", C.c_uint64),
        ("role_mask", C.c_uint32),
        ("clearance_level", C.c_uint32),
    ]


def bind_phase4(lib=None):
    lib = lib or load_lib()
    lib.bvm_aes256_gcm_has_hw.restype = C.c_int
    lib.bvm_aes256_gcm_encrypt.argtypes = [
        C.c_void_p, C.c_void_p, C.c_void_p, C.c_size_t,
        C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p,
    ]
    lib.bvm_aes256_gcm_decrypt.argtypes = [
        C.c_void_p, C.c_void_p, C.c_void_p, C.c_size_t,
        C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p,
    ]
    lib.bvm_kms_envelope_seal.argtypes = [
        C.c_void_p, C.c_uint32, C.c_char_p, C.c_char_p,
        C.c_void_p, C.c_size_t, C.c_void_p, C.POINTER(BvmKmsEnvelope),
    ]
    lib.bvm_kms_envelope_open.argtypes = [
        C.c_void_p, C.c_char_p, C.c_char_p,
        C.POINTER(BvmKmsEnvelope), C.c_void_p, C.c_size_t, C.c_void_p,
    ]
    lib.bvm_mldsa65_keygen_derand.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p]
    lib.bvm_mldsa65_sign_derand.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p, C.c_void_p]
    lib.bvm_mldsa65_verify.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p]
    lib.bvm_hybrid_sig_keygen_derand.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p]
    lib.bvm_hybrid_sig_sign.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p]
    lib.bvm_hybrid_sig_verify.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p]

    lib.bvm_zk_commit.argtypes = [C.c_uint64, C.c_void_p, C.POINTER(BvmZkCommitment)]
    lib.bvm_zk_prove_range.argtypes = [
        C.c_uint64, C.c_uint32, C.c_void_p, C.c_void_p, C.c_size_t,
        C.c_void_p, C.POINTER(BvmZkRangeProof),
    ]
    lib.bvm_zk_verify_range.argtypes = [
        C.POINTER(BvmZkCommitment), C.c_uint32, C.c_void_p, C.c_size_t,
        C.POINTER(BvmZkRangeProof),
    ]
    lib.bvm_enclave_alloc.argtypes = [C.c_size_t, C.POINTER(BvmEnclaveBuf)]
    lib.bvm_enclave_verify.argtypes = [C.POINTER(BvmEnclaveBuf)]
    lib.bvm_enclave_free.argtypes = [C.POINTER(BvmEnclaveBuf)]

    lib.bvm_dec_parse.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(BvmDecimal)]
    lib.bvm_dec_format.argtypes = [C.POINTER(BvmDecimal), C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)]
    lib.bvm_dec_add.argtypes = [C.POINTER(BvmDecimal), C.POINTER(BvmDecimal), C.POINTER(BvmDecimal)]
    lib.bvm_dec_sub.argtypes = [C.POINTER(BvmDecimal), C.POINTER(BvmDecimal), C.POINTER(BvmDecimal)]
    lib.bvm_dec_cmp.argtypes = [C.POINTER(BvmDecimal), C.POINTER(BvmDecimal)]
    lib.bvm_dec_cmp.restype = C.c_int

    lib.bvm_jit_compile.argtypes = [C.POINTER(BvmProgram), C.POINTER(C.c_void_p)]
    lib.bvm_jit_exec.argtypes = [C.c_void_p, C.POINTER(BvmRequestCtx), C.c_uint32, C.POINTER(BvmExecResult)]
    lib.bvm_jit_is_native.argtypes = [C.c_void_p]
    lib.bvm_jit_is_native.restype = C.c_int
    lib.bvm_jit_free.argtypes = [C.c_void_p]

    lib.bvm_jwt_verify.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(BvmAuthPolicy), C.POINTER(BvmAuthClaims)]
    lib.bvm_spiffe_validate.argtypes = [
        C.c_char_p, C.c_size_t, C.c_char_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t,
    ]
    lib.bvm_sql_ast_check.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(BvmAstResult)]
    lib.bvm_shell_ast_check.argtypes = [C.c_char_p, C.c_size_t, C.c_char_p, C.POINTER(BvmAstResult)]
    lib.bvm_i18n_scan.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(BvmI18nResult)]
    lib.bvm_deep_inspect_pii.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(BvmDeepResult)]
    lib.bvm_watermark_embed.argtypes = [
        C.c_char_p, C.c_size_t, C.c_void_p, C.c_char_p, C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t),
    ]
    lib.bvm_watermark_verify.argtypes = [
        C.c_char_p, C.c_size_t, C.c_void_p, C.c_char_p, C.POINTER(C.c_int),
    ]
    return lib
