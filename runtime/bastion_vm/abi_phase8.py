"""Phase 8 C11 ABI struct mirrors and ctypes bindings for libbastion_vm."""

import ctypes as C

from .abi import BvmProgram, load_lib
from .abi_phase4 import BVM_HYBRID_SIG_BYTES

BVM_X509_MAX_DER_BYTES = 4096
BVM_X509_MAX_CRL_REVOKED = 64
BVM_X509_CN_CAP = 96
BVM_X509_SPIFFE_CAP = 192
BVM_FROST_MAX_N = 16
BVM_ZK_SET_MAX_K = 16
BVM_HSM_USAGE_SIGN_ONLY = 1
BVM_HSM_USAGE_WRAP_ONLY = 2
BVM_HSM_MAX_DEK_BYTES = 64
BVM_EXTPROC_CONTINUE = 0
BVM_EXTPROC_MUTATE = 1
BVM_EXTPROC_IMMEDIATE_403 = 2
BVM_OBF_SPACED = 1 << 0
BVM_OBF_LEET = 1 << 1
BVM_OBF_ROT13 = 1 << 2


class BvmX509Cert(C.Structure):
    _fields_ = [
        ("serial", C.c_uint64), ("version", C.c_uint8), ("is_ca", C.c_uint8),
        ("has_path_len", C.c_uint8), ("path_len", C.c_uint8),
        ("not_before_unix", C.c_uint64), ("not_after_unix", C.c_uint64),
        ("issuer_cn", C.c_char * BVM_X509_CN_CAP),
        ("subject_cn", C.c_char * BVM_X509_CN_CAP),
        ("spiffe_uri", C.c_char * BVM_X509_SPIFFE_CAP),
        ("ed25519_pk", C.c_uint8 * 32), ("tbs_offset", C.c_size_t),
        ("tbs_len", C.c_size_t), ("sig", C.c_uint8 * 64),
    ]


class BvmX509CertParams(C.Structure):
    _fields_ = [
        ("serial", C.c_uint64), ("is_ca", C.c_uint8),
        ("has_path_len", C.c_uint8), ("path_len", C.c_uint8),
        ("not_before_unix", C.c_uint64), ("not_after_unix", C.c_uint64),
        ("issuer_cn", C.c_char_p), ("subject_cn", C.c_char_p),
        ("spiffe_uri", C.c_char_p),
        ("subject_ed_pk", C.c_uint8 * 32), ("issuer_ed_sk", C.c_uint8 * 64),
    ]


class BvmX509Crl(C.Structure):
    _fields_ = [
        ("issuer_cn", C.c_char * BVM_X509_CN_CAP),
        ("this_update_unix", C.c_uint64), ("next_update_unix", C.c_uint64),
        ("revoked_serials", C.c_uint64 * BVM_X509_MAX_CRL_REVOKED),
        ("revoked_count", C.c_size_t), ("tbs_offset", C.c_size_t),
        ("tbs_len", C.c_size_t), ("sig", C.c_uint8 * 64),
    ]


class BvmFrostVssCommit(C.Structure):
    _fields_ = [
        ("dealer_id", C.c_uint8), ("threshold", C.c_uint8),
        ("commits", (C.c_uint8 * 32) * BVM_FROST_MAX_N),
    ]


class BvmFrostShare(C.Structure):
    _fields_ = [
        ("dealer_id", C.c_uint8), ("receiver_id", C.c_uint8),
        ("scalar", C.c_uint8 * 32),
    ]


class BvmFrostKeypkg(C.Structure):
    _fields_ = [
        ("id", C.c_uint8), ("threshold", C.c_uint8), ("num_participants", C.c_uint8),
        ("secret_share", C.c_uint8 * 32), ("verify_share", C.c_uint8 * 32),
        ("group_pk", C.c_uint8 * 32),
        ("all_verify_shares", (C.c_uint8 * 32) * BVM_FROST_MAX_N),
    ]


class BvmFrostNonceCommit(C.Structure):
    _fields_ = [
        ("id", C.c_uint8), ("hide_point", C.c_uint8 * 32), ("bind_point", C.c_uint8 * 32),
    ]


class BvmFrostNonceSecret(C.Structure):
    _fields_ = [("id", C.c_uint8), ("d", C.c_uint8 * 32), ("e", C.c_uint8 * 32)]


class BvmFrostSigShare(C.Structure):
    _fields_ = [("id", C.c_uint8), ("z", C.c_uint8 * 32)]


class BvmZkSetProof(C.Structure):
    _fields_ = [
        ("set_size", C.c_uint32),
        ("e", (C.c_uint8 * 32) * BVM_ZK_SET_MAX_K),
        ("s", (C.c_uint8 * 32) * BVM_ZK_SET_MAX_K),
    ]


class BvmStaticVerifyReport(C.Structure):
    _fields_ = [
        ("passed", C.c_uint8), ("exact_max_fuel_bound", C.c_uint32),
        ("reachable_insns", C.c_uint32), ("error_pc", C.c_uint32),
        ("error_code", C.c_int32), ("error_msg", C.c_char * 96),
    ]


class BvmMediaScanResult(C.Structure):
    _fields_ = [
        ("kind", C.c_uint32), ("blocked", C.c_uint8), ("polyglot_detected", C.c_uint8),
        ("obfuscation_flags", C.c_uint32), ("extracted_chunks", C.c_uint32),
        ("reason", C.c_char * 96),
    ]


class BvmModelScanResult(C.Structure):
    _fields_ = [
        ("blocked", C.c_uint8), ("format", C.c_uint32), ("opcodes_scanned", C.c_uint32),
        ("dangerous_symbol", C.c_char * 64), ("reason", C.c_char * 96),
    ]


class BvmSlsaProvenance(C.Structure):
    _fields_ = [
        ("artifact_sha256", C.c_uint8 * 32), ("builder_spiffe", C.c_char * 128),
        ("source_commit", C.c_char * 64), ("hybrid_sig", C.c_uint8 * BVM_HYBRID_SIG_BYTES),
    ]


class BvmExtprocDecision(C.Structure):
    _fields_ = [
        ("action", C.c_uint32), ("grpc_status", C.c_uint32), ("http_status", C.c_uint16),
        ("mutated_body", C.c_char * 4096), ("mutated_len", C.c_size_t),
        ("reason", C.c_char * 96),
    ]


class BvmHsmWrappedDek(C.Structure):
    _fields_ = [
        ("kek_id", C.c_uint32), ("nonce", C.c_uint8 * 12),
        ("ciphertext", C.c_uint8 * BVM_HSM_MAX_DEK_BYTES),
        ("dek_len", C.c_size_t), ("tag", C.c_uint8 * 16),
    ]


def bind_phase8(lib=None):
    lib = lib or load_lib()
    lib.bvm_x509_build_cert.argtypes = [C.POINTER(BvmX509CertParams), C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t)]
    lib.bvm_x509_parse_der.argtypes = [C.c_void_p, C.c_size_t, C.POINTER(BvmX509Cert)]
    lib.bvm_x509_build_crl.argtypes = [
        C.c_char_p, C.c_uint64, C.c_uint64, C.POINTER(C.c_uint64), C.c_size_t,
        C.c_void_p, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t),
    ]
    lib.bvm_x509_verify_crl.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.POINTER(BvmX509Crl)]
    lib.bvm_x509_verify_chain.argtypes = [
        C.POINTER(C.c_void_p), C.POINTER(C.c_size_t), C.c_size_t,
        C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.c_uint64, C.POINTER(BvmX509Cert),
    ]
    lib.bvm_x509_extract_spiffe.argtypes = [C.POINTER(BvmX509Cert), C.c_char_p, C.c_char_p, C.c_size_t]

    lib.bvm_frost_dkg_deal.argtypes = [
        C.c_uint8, C.c_uint8, C.c_uint8, C.c_void_p,
        C.POINTER(BvmFrostVssCommit), C.POINTER(BvmFrostShare),
    ]
    lib.bvm_frost_dkg_verify_share.argtypes = [C.POINTER(BvmFrostShare), C.POINTER(BvmFrostVssCommit)]
    lib.bvm_frost_dkg_finalize.argtypes = [
        C.c_uint8, C.c_uint8, C.c_uint8, C.POINTER(BvmFrostShare),
        C.POINTER(BvmFrostVssCommit), C.POINTER(BvmFrostKeypkg),
    ]
    lib.bvm_frost_commit.argtypes = [
        C.POINTER(BvmFrostKeypkg), C.c_void_p,
        C.POINTER(BvmFrostNonceSecret), C.POINTER(BvmFrostNonceCommit),
    ]
    lib.bvm_frost_sign_share.argtypes = [
        C.POINTER(BvmFrostKeypkg), C.POINTER(BvmFrostNonceSecret),
        C.POINTER(BvmFrostNonceCommit), C.c_size_t, C.c_void_p, C.c_size_t,
        C.POINTER(BvmFrostSigShare),
    ]
    lib.bvm_frost_aggregate.argtypes = [
        C.POINTER(BvmFrostKeypkg), C.POINTER(BvmFrostNonceCommit),
        C.POINTER(BvmFrostSigShare), C.c_size_t, C.c_void_p, C.c_size_t,
        C.c_void_p, C.POINTER(C.c_uint8),
    ]

    lib.bvm_zk_prove_set_member.argtypes = [
        C.POINTER(C.c_void_p), C.c_uint32, C.c_uint32, C.c_void_p,
        C.c_void_p, C.c_size_t, C.c_void_p, C.POINTER(BvmZkSetProof),
    ]
    lib.bvm_zk_verify_set_member.argtypes = [
        C.POINTER(C.c_void_p), C.c_uint32, C.c_void_p, C.c_size_t, C.POINTER(BvmZkSetProof),
    ]

    lib.bvm_verify_bytecode.argtypes = [C.POINTER(BvmProgram), C.POINTER(BvmStaticVerifyReport)]
    lib.bvm_export_smtlib2.argtypes = [
        C.POINTER(BvmProgram), C.POINTER(BvmProgram),
        C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t),
    ]
    lib.bvm_multimodal_scan.argtypes = [C.c_void_p, C.c_size_t, C.POINTER(BvmMediaScanResult)]
    lib.bvm_deobfuscate_text.argtypes = [C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.POINTER(C.c_uint32)]
    lib.bvm_model_scan_pickle.argtypes = [C.c_void_p, C.c_size_t, C.POINTER(BvmModelScanResult)]
    lib.bvm_model_scan_safetensors.argtypes = [C.c_void_p, C.c_size_t, C.POINTER(BvmModelScanResult)]
    lib.bvm_model_scan_gguf.argtypes = [C.c_void_p, C.c_size_t, C.POINTER(BvmModelScanResult)]
    lib.bvm_slsa_sign_provenance.argtypes = [
        C.c_void_p, C.c_char_p, C.c_char_p, C.c_void_p, C.c_void_p, C.POINTER(BvmSlsaProvenance),
    ]
    lib.bvm_slsa_verify_provenance.argtypes = [
        C.POINTER(BvmSlsaProvenance), C.c_void_p, C.c_char_p, C.c_void_p,
    ]
    lib.bvm_grpc_frame_encode.argtypes = [
        C.c_uint8, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t),
    ]
    lib.bvm_grpc_inspect_extproc.argtypes = [
        C.c_void_p, C.c_char_p, C.c_void_p, C.c_size_t,
        C.POINTER(BvmExtprocDecision), C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t),
    ]
    lib.bvm_hsm_open.argtypes = [C.c_void_p, C.POINTER(C.c_void_p)]
    lib.bvm_hsm_generate_key.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32, C.c_void_p]
    lib.bvm_hsm_sign.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_size_t, C.c_void_p]
    lib.bvm_hsm_wrap_dek.argtypes = [
        C.c_void_p, C.c_uint32, C.c_void_p, C.c_size_t, C.c_void_p, C.POINTER(BvmHsmWrappedDek),
    ]
    lib.bvm_hsm_unwrap_dek.argtypes = [
        C.c_void_p, C.POINTER(BvmHsmWrappedDek), C.c_void_p, C.c_size_t, C.POINTER(C.c_size_t),
    ]
    lib.bvm_hsm_rewrap_dek.argtypes = [
        C.c_void_p, C.POINTER(BvmHsmWrappedDek), C.c_uint32, C.c_void_p, C.POINTER(BvmHsmWrappedDek),
    ]
    lib.bvm_hsm_close.argtypes = [C.c_void_p]
    return lib
