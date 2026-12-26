"""Phase 8 gold-master Python wrappers backed by native libbastion_vm."""

import ctypes as C

from .abi import BVM_OK, BvmProgram, load_lib
from .abi_phase8 import (
    BVM_HSM_USAGE_SIGN_ONLY,
    BVM_HSM_USAGE_WRAP_ONLY,
    BVM_X509_MAX_DER_BYTES,
    BVM_X509_SPIFFE_CAP,
    BvmExtprocDecision,
    BvmFrostKeypkg,
    BvmFrostNonceCommit,
    BvmFrostNonceSecret,
    BvmFrostShare,
    BvmFrostSigShare,
    BvmFrostVssCommit,
    BvmHsmWrappedDek,
    BvmMediaScanResult,
    BvmModelScanResult,
    BvmSlsaProvenance,
    BvmStaticVerifyReport,
    BvmX509Cert,
    BvmX509CertParams,
    bind_phase8,
)


def _ed_pair(seed_byte: int) -> tuple[bytes, bytes]:
    lib = load_lib()
    pk, sk = (C.c_uint8 * 32)(), (C.c_uint8 * 64)()
    sd = (C.c_uint8 * 32)(*([seed_byte] * 32))
    lib.bvm_ed25519_keypair(sd, pk, sk)
    return bytes(pk), bytes(sk)


def x509_build_and_verify_svid(domain: str = "corp.local", now_s: int = 1760000100) -> dict:
    lib = bind_phase8()
    rpk, rsk = _ed_pair(0xA1)
    ipk, isk = _ed_pair(0xA2)
    lpk, _ = _ed_pair(0xA3)

    def _make_cert(serial, is_ca, has_pl, pl, iss_cn, sub_cn, spiffe, sub_pk, iss_sk):
        p = BvmX509CertParams()
        p.serial = serial
        p.is_ca = is_ca
        p.has_path_len = has_pl
        p.path_len = pl
        p.not_before_unix = now_s - 3600
        p.not_after_unix = now_s + 86400
        p.issuer_cn = iss_cn.encode("utf-8")
        p.subject_cn = sub_cn.encode("utf-8")
        p.spiffe_uri = spiffe.encode("utf-8") if spiffe else None
        C.memmove(p.subject_ed_pk, sub_pk, 32)
        C.memmove(p.issuer_ed_sk, iss_sk, 64)
        buf = (C.c_uint8 * BVM_X509_MAX_DER_BYTES)()
        olen = C.c_size_t(0)
        rc = lib.bvm_x509_build_cert(C.byref(p), buf, BVM_X509_MAX_DER_BYTES, C.byref(olen))
        if rc != BVM_OK:
            raise RuntimeError(f"bvm_x509_build_cert failed: {rc}")
        return bytes(buf[:olen.value])

    root_der = _make_cert(1, 1, 1, 1, "BastionRootCA", "BastionRootCA", None, rpk, rsk)
    int_der = _make_cert(2, 1, 1, 0, "BastionRootCA", "BastionIntCA", None, ipk, rsk)
    leaf_uri = f"spiffe://{domain}/agent/planner"
    leaf_der = _make_cert(3, 0, 0, 0, "BastionIntCA", "planner", leaf_uri, lpk, isk)
    revoked_arr = (C.c_uint64 * 1)(99)
    crl_buf = (C.c_uint8 * 2048)()
    crl_len = C.c_size_t(0)
    lib.bvm_x509_build_crl(b"BastionIntCA", now_s - 60, now_s + 3600, revoked_arr, 1, isk, crl_buf, 2048, C.byref(crl_len))

    c_ptrs = (C.c_void_p * 2)(C.cast(C.c_char_p(leaf_der), C.c_void_p), C.cast(C.c_char_p(int_der), C.c_void_p))
    c_lens = (C.c_size_t * 2)(len(leaf_der), len(int_der))
    out_leaf = BvmX509Cert()
    rc = lib.bvm_x509_verify_chain(
        c_ptrs, c_lens, 2, root_der, len(root_der), crl_buf, crl_len.value, now_s, C.byref(out_leaf),
    )
    svid_buf = C.create_string_buffer(BVM_X509_SPIFFE_CAP)
    svid_rc = lib.bvm_x509_extract_spiffe(C.byref(out_leaf), domain.encode("utf-8"), svid_buf, BVM_X509_SPIFFE_CAP)
    # Also verify revoked leaf fails
    rev_leaf = _make_cert(99, 0, 0, 0, "BastionIntCA", "revoked", leaf_uri, lpk, isk)
    r_ptrs = (C.c_void_p * 2)(C.cast(C.c_char_p(rev_leaf), C.c_void_p), C.cast(C.c_char_p(int_der), C.c_void_p))
    r_lens = (C.c_size_t * 2)(len(rev_leaf), len(int_der))
    rev_rc = lib.bvm_x509_verify_chain(
        r_ptrs, r_lens, 2, root_der, len(root_der), crl_buf, crl_len.value, now_s, C.byref(out_leaf),
    )
    return {
        "valid": (rc == BVM_OK and svid_rc == BVM_OK),
        "spiffe_uri": svid_buf.value.decode("utf-8"),
        "revoked_rejected": (rev_rc != BVM_OK),
    }


def frost_3of5_sign_and_verify(msg: bytes = b"frost-gold-tx") -> dict:
    lib = bind_phase8()
    t, n = 3, 5
    commits = (BvmFrostVssCommit * n)()
    all_shares = [[None] * n for _ in range(n)]
    for d in range(n):
        sh = (BvmFrostShare * n)()
        sd = (C.c_uint8 * 32)(*([0xB0 + d] * 32))
        rc = lib.bvm_frost_dkg_deal(d + 1, t, n, sd, C.byref(commits[d]), sh)
        if rc != BVM_OK:
            raise RuntimeError(f"dkg_deal failed: {rc}")
        for r in range(n):
            all_shares[r][d] = sh[r]
    pkgs = (BvmFrostKeypkg * n)()
    for r in range(n):
        sh_for_me = (BvmFrostShare * n)(*all_shares[r])
        rc = lib.bvm_frost_dkg_finalize(r + 1, t, n, sh_for_me, commits, C.byref(pkgs[r]))
        if rc != BVM_OK:
            raise RuntimeError(f"dkg_finalize failed: {rc}")
    signers = [0, 2, 4]
    nsec = (BvmFrostNonceSecret * t)()
    ncom = (BvmFrostNonceCommit * t)()
    for i, idx in enumerate(signers):
        rs = (C.c_uint8 * 32)(*([0xC0 + i] * 32))
        lib.bvm_frost_commit(C.byref(pkgs[idx]), rs, C.byref(nsec[i]), C.byref(ncom[i]))
    ss = (BvmFrostSigShare * t)()
    for i, idx in enumerate(signers):
        lib.bvm_frost_sign_share(C.byref(pkgs[idx]), C.byref(nsec[i]), ncom, t, msg, len(msg), C.byref(ss[i]))
    sig = (C.c_uint8 * 64)()
    blamed = C.c_uint8(0)
    rc = lib.bvm_frost_aggregate(C.byref(pkgs[0]), ncom, ss, t, msg, len(msg), sig, C.byref(blamed))
    ed_rc = lib.bvm_ed25519_verify(msg, len(msg), pkgs[0].group_pk, sig)
    return {
        "verified": (rc == BVM_OK and ed_rc == BVM_OK),
        "group_pk_hex": bytes(pkgs[0].group_pk).hex()[:16],
        "sig_bytes": 64,
        "blamed_id": blamed.value,
    }


def static_verify_and_smt2(base_dsl: str, cand_dsl: str) -> dict:
    lib = bind_phase8()
    pb, pc = BvmProgram(), BvmProgram()
    lib.bvm_compile(base_dsl.encode("utf-8"), len(base_dsl), C.byref(pb))
    lib.bvm_compile(cand_dsl.encode("utf-8"), len(cand_dsl), C.byref(pc))
    rep = BvmStaticVerifyReport()
    rc = lib.bvm_verify_bytecode(C.byref(pb), C.byref(rep))
    buf = C.create_string_buffer(16384)
    olen = C.c_size_t(0)
    erc = lib.bvm_export_smtlib2(C.byref(pb), C.byref(pc), buf, 16384, C.byref(olen))
    return {
        "passed": (rc == BVM_OK and rep.passed == 1),
        "max_fuel": rep.exact_max_fuel_bound,
        "reachable_insns": rep.reachable_insns,
        "smt2_ok": (erc == BVM_OK and olen.value > 0),
        "smt2": buf.value[:olen.value].decode("utf-8"),
    }


def scan_media_bytes(data: bytes) -> dict:
    lib = bind_phase8()
    res = BvmMediaScanResult()
    lib.bvm_multimodal_scan(data, len(data), C.byref(res))
    return {
        "kind": res.kind, "blocked": bool(res.blocked),
        "polyglot": bool(res.polyglot_detected),
        "obf_flags": res.obfuscation_flags,
        "reason": res.reason.decode("utf-8", errors="replace"),
    }


def scan_pickle_bytes(data: bytes) -> dict:
    lib = bind_phase8()
    res = BvmModelScanResult()
    lib.bvm_model_scan_pickle(data, len(data), C.byref(res))
    return {
        "blocked": bool(res.blocked),
        "symbol": res.dangerous_symbol.decode("utf-8", errors="replace"),
        "reason": res.reason.decode("utf-8", errors="replace"),
    }


def grpc_extproc_check(payload: bytes, tenant: str = "gold") -> dict:
    lib = bind_phase8()
    frame = (C.c_uint8 * (len(payload) + 32))()
    flen = C.c_size_t(0)
    lib.bvm_grpc_frame_encode(0, payload, len(payload), frame, len(frame), C.byref(flen))
    dec = BvmExtprocDecision()
    resp = (C.c_uint8 * 8192)()
    rlen = C.c_size_t(0)
    key = (C.c_uint8 * 32)(*([0x51] * 32))
    lib.bvm_grpc_inspect_extproc(key, tenant.encode("utf-8"), frame, flen.value, C.byref(dec), resp, 8192, C.byref(rlen))
    return {
        "action": dec.action, "grpc_status": dec.grpc_status,
        "http_status": dec.http_status,
        "reason": dec.reason.decode("utf-8", errors="replace"),
    }


def hsm_rewrap_check() -> dict:
    lib = bind_phase8()
    sess = C.c_void_p()
    pin = (C.c_uint8 * 32)(*([0x77] * 32))
    if lib.bvm_hsm_open(pin, C.byref(sess)) != BVM_OK:
        return {"ok": False}
    try:
        pk1, pk2 = (C.c_uint8 * 32)(), (C.c_uint8 * 32)()
        lib.bvm_hsm_generate_key(sess, 10, BVM_HSM_USAGE_WRAP_ONLY, pk1)
        lib.bvm_hsm_generate_key(sess, 20, BVM_HSM_USAGE_WRAP_ONLY, pk2)
        lib.bvm_hsm_generate_key(sess, 30, BVM_HSM_USAGE_SIGN_ONLY, pk2)
        dek = b"\xde\xad\xbe\xef" * 8
        n1, n2 = (C.c_uint8 * 12)(*([1] * 12)), (C.c_uint8 * 12)(*([2] * 12))
        w1, w2 = BvmHsmWrappedDek(), BvmHsmWrappedDek()
        lib.bvm_hsm_wrap_dek(sess, 10, dek, len(dek), n1, C.byref(w1))
        lib.bvm_hsm_rewrap_dek(sess, C.byref(w1), 20, n2, C.byref(w2))
        out = (C.c_uint8 * 64)()
        olen = C.c_size_t(0)
        lib.bvm_hsm_unwrap_dek(sess, C.byref(w2), out, 64, C.byref(olen))
        bad_use = lib.bvm_hsm_wrap_dek(sess, 30, dek, len(dek), n1, C.byref(w1)) != BVM_OK
        return {"ok": bytes(out[:olen.value]) == dek and bad_use, "sign_only_enforced": bad_use}
    finally:
        lib.bvm_hsm_close(sess)
