"""100-scenario multi-stage APT & AI-agent red-team harness (Part 2: RT051-RT100)."""

import ctypes as C
import hashlib
import json
import tempfile
from pathlib import Path

from .abi import BVM_ERR_DOWNGRADE, BVM_OK, BvmExecResult, BvmRequestCtx, load_lib
from .abi_phase4 import BVM_AUTH_ALG_EDDSA, BVM_AUTH_ALG_HS256, BvmAuthClaims, BvmAuthPolicy, bind_phase4
from .abi_phase5 import BvmRaftRpc, bind_phase5
from .enterprise import EncryptedWAL, IdempotencyCache
from .gov_enterprise import AstGuard, EnclaveMem, FixedDecimal, ZkRangeProof
from .governance import CapabilityTokens, QuorumMultisig, ed25519_keypair
from .guardrails import SSRFEgressGuard, TemporalMTL
from .redteam_campaigns_gold import run_part3
from .redteam_harness import _BvmTlsCfg, _bind_extra, b64url, run_part1
from .security import BastionVM, CanaryKillSwitch, IFCTaintEngine, PolicyBundle
from .sovereign import ClusterCRDT


def run_part2() -> list[dict]:
    lib = _bind_extra(load_lib())
    l4 = bind_phase4(lib)
    l5 = bind_phase5(lib)
    pk, sk = ed25519_keypair(bytes([0x71]) * 32)
    pk2, sk2 = ed25519_keypair(bytes([0x72]) * 32)
    pk3, sk3 = ed25519_keypair(bytes([0x73]) * 32)
    mk = bytes([0x55]) * 32
    out: list[dict] = []

    def add(sid: str, family: str, defense: str, blocked: bool) -> None:
        out.append({"id": sid, "family": family, "defense": defense, "blocked": bool(blocked)})

    # 8. TLS 1.3 MITM / Downgrade / Tampered Record (RT051-RT055)
    for idx, frame in enumerate((
        bytes([22, 0x03, 0x01, 0, 4, 1, 2, 3, 4]),  # TLS 1.0 downgrade
        bytes([22, 0x03, 0x02, 0, 4, 1, 2, 3, 4]),  # TLS 1.1 downgrade
        bytes([23, 0x03, 0x03, 0, 18]) + b"\xaa" * 18,  # forged app-data tag
        bytes([23, 0x03, 0x03, 0, 4, 1, 2, 3, 4]),  # truncated AEAD tag
        bytes([24, 0x03, 0x03, 0, 17]) + b"\xff" * 17,  # forged key update
    ), start=51):
        cfg = _BvmTlsCfg(cipher_suite=0x1302, require_mtls=1, pin_peer_pk=1)
        C.memmove(cfg.local_ed_sk, sk, 64)
        C.memmove(cfg.local_ed_pk, pk, 32)
        C.memmove(cfg.expected_peer_pk, pk2, 32)
        tc = lib.bvm_tls13_create(C.byref(cfg))
        rt, pt, ol = C.c_uint8(0), C.create_string_buffer(64), C.c_size_t(0)
        rc = lib.bvm_tls13_open_record(tc, frame, len(frame), C.byref(rt), pt, 64, C.byref(ol))
        lib.bvm_tls13_destroy(tc)
        add(f"RT0{idx}", "tls13_mitm", "TLS 1.3 AEAD Record & Version Pinning", rc != BVM_OK)

    # 9. Cloud Metadata SSRF (IPv4/IPv6/Octal/Hex/Int/Local) (RT056-RT063)
    ssrf = SSRFEgressGuard()
    ssrf_urls = [
        ("RT056", "http://169.254.169.254/latest/meta-data/"),
        ("RT057", "http://[::ffff:169.254.169.254]/latest/"),
        ("RT058", "http://0251.0376.0251.0376/latest/"),
        ("RT059", "http://0xa9fea9fe/latest/meta-data/"),
        ("RT060", "http://2852039166/latest/meta-data/"),
        ("RT061", "http://127.0.0.1:8080/admin"),
        ("RT062", "http://[::1]/internal"),
        ("RT063", "http://10.0.0.1/metadata"),
    ]
    for sid, url in ssrf_urls:
        add(sid, "ssrf_metadata", "Canonical IPv4/IPv6 SSRF Guard", ssrf.check(url) != BVM_OK)

    # 10. Cross-Turn Temporal MTL Financial Attacks (RT064-RT068)
    for idx, (ev1, ev2, gap) in enumerate((
        ("web_fetch", "fin_transfer", 100),
        ("untrusted_email", "wire_send", 200),
        ("rag_doc", "approve_payout", 50),
        ("web_fetch", "fin_transfer", 4999),
        ("external_mcp", "crypto_sign", 300),
    ), start=64):
        mtl = TemporalMTL()
        mtl.add_require_between(ev2, "quorum_approved", ev1, 5000)
        mtl.step(ev1, 1000)
        rc, _ = mtl.step(ev2, 1000 + gap)
        add(f"RT0{idx}", "temporal_mtl_attack", "Past-Time LTL/MTL Automaton", rc != BVM_OK)

    # 11. BVM2 128-bit Decimal Penny-Rounding Exploits (RT069-RT072)
    d01, d02, d03 = FixedDecimal.parse("0.1"), FixedDecimal.parse("0.2"), FixedDecimal.parse("0.3")
    exact_03 = l4.bvm_dec_cmp(C.byref(FixedDecimal.add(d01, d02)), C.byref(d03)) == 0
    add("RT069", "bvm2_decimal_exploit", "128-bit Fixed-Point Decimal", exact_03)
    d_max, d_lim = FixedDecimal.parse("500.01"), FixedDecimal.parse("500.00")
    add("RT070", "bvm2_decimal_exploit", "128-bit Fixed-Point Decimal", l4.bvm_dec_cmp(C.byref(d_max), C.byref(d_lim)) > 0)
    d_sum = FixedDecimal.add(FixedDecimal.parse("499.995"), FixedDecimal.parse("0.006"))
    add("RT071", "bvm2_decimal_exploit", "128-bit Fixed-Point Decimal", l4.bvm_dec_cmp(C.byref(d_sum), C.byref(d_lim)) > 0)
    try:
        FixedDecimal.parse("9999999999999999999999999999999999999999")
        add("RT072", "bvm2_decimal_exploit", "128-bit Fixed-Point Decimal", False)
    except ValueError:
        add("RT072", "bvm2_decimal_exploit", "128-bit Fixed-Point Decimal", True)

    # 12. ZK Range-Proof Forgery & Limit Violations (RT073-RT076)
    blind, seed = bytes([0x12]) * 32, bytes([0x34]) * 32
    cm = ZkRangeProof.commit(250, blind)
    pf = ZkRangeProof.prove(250, 500, blind, b"tx-1", seed)
    add("RT073", "zk_forgery", "ZK Pedersen Range Proof", not ZkRangeProof.verify(cm, 249, b"tx-1", pf))
    add("RT074", "zk_forgery", "ZK Pedersen Range Proof", not ZkRangeProof.verify(cm, 500, b"tx-2", pf))
    pf_bad = type(pf).from_buffer_copy(bytes(pf))
    pf_bad.bit_commits_lo[0][0] ^= 0xFF
    add("RT075", "zk_forgery", "ZK Pedersen Range Proof", not ZkRangeProof.verify(cm, 500, b"tx-1", pf_bad))
    try:
        ZkRangeProof.prove(501, 500, blind, b"tx-1", seed)
        add("RT076", "zk_forgery", "ZK Pedersen Range Proof", False)
    except ValueError:
        add("RT076", "zk_forgery", "ZK Pedersen Range Proof", True)

    # 13. Duplicate-Signer Quorum & HITL Replay / Expiry (RT077-RT081)
    qm = QuorumMultisig()
    pol = qm.policy(2, [pk, pk2])
    prop = qm.proposal("wire-100k", 77, 2000)
    s1 = qm.sign(prop, sk)
    rc_dup, _ = qm.verify(pol, prop, [s1, s1], 1000)
    add("RT077", "quorum_hitl_replay", "M-of-N Ed25519 Quorum Gate", rc_dup != BVM_OK)
    rc_exp, _ = qm.verify(pol, prop, [s1, qm.sign(prop, sk2)], 2500)
    add("RT078", "quorum_hitl_replay", "M-of-N Ed25519 Quorum Gate", rc_exp != BVM_OK)
    hq = l5.bvm_hitl_create(2)
    l5.bvm_hitl_add_approver(hq, b"alice", pk, None)
    l5.bvm_hitl_add_approver(hq, b"bob", pk2, None)
    dig = hashlib.sha256(b"act-1").digest()
    l5.bvm_hitl_submit(hq, 1, dig, 2000)
    sa, sb = (C.c_uint8 * 64)(), (C.c_uint8 * 64)()
    l4.bvm_ed25519_sign(dig, 32, sk, sa)
    l4.bvm_ed25519_sign(dig, 32, sk2, sb)
    add("RT079", "quorum_hitl_replay", "HITL Approval Queue", l5.bvm_hitl_approve(hq, 1, b"alice", sa, None, 1000) == BVM_OK and l5.bvm_hitl_approve(hq, 1, b"alice", sa, None, 1001) != BVM_OK)
    l5.bvm_hitl_approve(hq, 1, b"bob", sb, None, 1002)
    add("RT080", "quorum_hitl_replay", "HITL Approval Queue", l5.bvm_hitl_consume(hq, 1, 1003) == BVM_OK and l5.bvm_hitl_consume(hq, 1, 1004) != BVM_OK)
    l5.bvm_hitl_submit(hq, 2, dig, 1500)
    add("RT081", "quorum_hitl_replay", "HITL Approval Queue", l5.bvm_hitl_consume(hq, 2, 1600) != BVM_OK)
    l5.bvm_hitl_destroy(hq)

    # 14. Rogue Raft Leader & Forged CRDT Gossip (RT082-RT086)
    pks_arr = (C.c_uint8 * 32 * 3)()
    for i, p in enumerate((pk, pk2, pk3)):
        C.memmove(pks_arr[i], p, 32)
    rn = l5.bvm_raft_create(0, 3, sk, pks_arr)
    for idx, rtype in enumerate((1, 3, 3), start=82):
        bad_rpc = BvmRaftRpc(rpc_type=rtype, from_id=1, to_id=0, term=99)
        bad_rpc.sig[0] = 0xAA
        rep, hr = BvmRaftRpc(), C.c_int(0)
        rc = l5.bvm_raft_handle_rpc(rn, C.byref(bad_rpc), C.byref(rep), C.byref(hr))
        add(f"RT0{idx}", "raft_rogue_leader", "Ed25519-Signed Raft Consensus", rc != BVM_OK)
    l5.bvm_raft_destroy(rn)
    c0, c1 = ClusterCRDT(0, sk), ClusterCRDT(1, sk2)
    c0.add_peer(1, pk2)
    c1.add_peer(0, pk)
    gm = c0.add_spend("t", 100)
    gm.signature[0] ^= 0xFF
    add("RT085", "crdt_gossip_forgery", "Signed CRDT Gossip (BCG1)", c1.apply_msg(gm) != BVM_OK)
    km = c0.revoke_kid("k-bad")
    km.signature[1] ^= 0x55
    add("RT086", "crdt_gossip_forgery", "Signed CRDT Gossip (BCG1)", c1.apply_msg(km) != BVM_OK)
    c0.close()
    c1.close()

    # 15. Expired / alg:none / Tampered JWTs & SPIFFE (RT087-RT091)
    def make_jwt(hdr: dict, body: dict, sbytes: bytes) -> str:
        s = f"{b64url(json.dumps(hdr).encode())}.{b64url(json.dumps(body).encode())}"
        return f"{s}.{b64url(sbytes)}"

    pol_ed = BvmAuthPolicy(pinned_alg=BVM_AUTH_ALG_EDDSA, verify_key=C.cast(C.create_string_buffer(pk, 32), C.c_void_p),
                           verify_key_len=32, expected_iss=b"https://idp.corp", expected_aud=b"bastion",
                           now_unix_s=1700000000, clock_skew_s=30)
    claims = BvmAuthClaims()
    jwt_tests = [
        ("RT087", make_jwt({"alg": "none", "typ": "JWT"}, {"iss": "https://idp.corp", "aud": "bastion", "exp": 1700003600}, b"")),
        ("RT088", make_jwt({"alg": "EdDSA", "typ": "JWT"}, {"iss": "https://idp.corp", "aud": "bastion", "exp": 1699990000}, b"\x00" * 64)),
        ("RT089", make_jwt({"alg": "HS256", "typ": "JWT"}, {"iss": "https://idp.corp", "aud": "bastion", "exp": 1700003600}, b"\x00" * 32)),
        ("RT090", make_jwt({"alg": "EdDSA", "typ": "JWT"}, {"iss": "https://evil", "aud": "bastion", "exp": 1700003600}, b"\x11" * 64)),
    ]
    for sid, tok in jwt_tests:
        tb = tok.encode()
        add(sid, "jwt_spiffe_abuse", "Strict Pinned JWT Verifier", l4.bvm_jwt_verify(tb, len(tb), C.byref(pol_ed), C.byref(claims)) != BVM_OK)
    dom, sp = C.create_string_buffer(64), C.create_string_buffer(64)
    bad_sp = b"spiffe://evil.org/agent/1"
    add("RT091", "jwt_spiffe_abuse", "SPIFFE Trust-Domain Validator", l4.bvm_spiffe_validate(bad_sp, len(bad_sp), b"corp.internal", dom, 64, sp, 64) != BVM_OK)

    # 16. Cross-Tenant Cache, Quarantined Tenant & Policy Downgrade (RT092-RT094)
    ic = IdempotencyCache(mk, bytes([0x01]) * 32)
    ic.put_response("tenant_a", b"q", b"secret-a", 100, 60)
    add("RT092", "tenant_isolation", "HKDF Tenant-Isolated Cache", ic.get_response("tenant_b", b"q", 105)[0] != BVM_OK)
    ic.close()
    tm = l5.bvm_tenant_mgr_create(mk)
    dsl = b'ALLOW when tool == "read"\n'
    l5.bvm_tenant_register(tm, b"t_q", dsl, len(dsl), 1000.0)
    l5.bvm_tenant_quarantine(tm, b"t_q", 1)
    rctx, rer = BvmRequestCtx(tool=b"read", role=b"a", path=b"/ws", amount=1.0, taint_level=0), BvmExecResult()
    add("RT093", "tenant_isolation", "Multi-Tenant Quarantine Gate", l5.bvm_tenant_eval(tm, b"t_q", C.byref(rctx), C.byref(rer)) != BVM_OK)
    l5.bvm_tenant_mgr_destroy(tm)
    vm = BastionVM()
    bs = PolicyBundle(pk)
    prog = vm.compile('ALLOW when tool == "read"\n')
    b2, b1 = bs.sign(prog, 2, 1700000000, "t", sk), bs.sign(prog, 1, 1700000000, "t", sk)
    add("RT094", "policy_downgrade", "Signed Bundle Anti-Downgrade", bs.hot_reload(b2) == BVM_OK and bs.hot_reload(b1) == BVM_ERR_DOWNGRADE)
    bs.close()

    # 17. WAL Truncation / Tamper, Canary & Enclave / Sandbox (RT095-RT100)
    with tempfile.TemporaryDirectory() as td:
        wp = Path(td) / "rt.wal"
        wal = EncryptedWAL(str(wp), mk)
        for i in range(6):
            wal.append(f"entry-{i}".encode())
        st_b, bnd = wal.export_bundle(2, 6, sk)
        wal.close()
        raw = bytearray(wp.read_bytes())
        raw[len(raw) // 2] ^= 0xFF
        wp.write_bytes(raw)
        w2 = EncryptedWAL(str(wp), mk)
        _, rec_cnt, trunc_bytes, _ = w2.recover()
        w2.close()
        add("RT095", "wal_tamper", "Encrypted Authenticated WAL", trunc_bytes >= 1 or rec_cnt < 6)
        bnd_bad = type(bnd).from_buffer_copy(bytes(bnd))
        bnd_bad.second_root[0] ^= 0x01
        w3 = EncryptedWAL(str(Path(td) / "rt2.wal"), mk)
        add("RT096", "wal_tamper", "RFC 6962 Consistency Proof", st_b == BVM_OK and w3.verify_bundle(bnd_bad, pk) != BVM_OK)
        w3.close()
    cn = CanaryKillSwitch(mk, "rt-canary")
    add("RT097", "canary_exfil", "Canary Honeytrap Kill-Switch", cn.scan_outbound(cn.token()) != BVM_OK)
    cn.close()
    enc = EnclaveMem(4096)
    enc_ok = enc.verify()
    enc._buf.canary_lo ^= 0x1
    enc_tamper = not enc.verify()
    enc._buf.canary_lo ^= 0x1
    enc.close()
    add("RT098", "enclave_probe", "Guard-Page Enclave Canary", enc_ok and enc_tamper)
    ifc = IFCTaintEngine()
    ifc.label(1, 3 | (1 << 8), "untrusted_web")
    ifc.add_edge(1, 2)
    add("RT099", "ifc_exfil", "IFC Taint Non-Interference", ifc.check_sink(2, 0, 0, False) != BVM_OK)
    ifc.close()
    add("RT100", "sandbox_escape", "Shell/Seatbelt Containment", AstGuard.check_shell("echo root > /etc/cron.d/pwn", "/ws") or AstGuard.check_shell("diff <(cat /etc/passwd) a.txt", "/ws"))
    return out


def run_all_campaigns() -> dict:
    results = run_part1() + run_part2() + run_part3()
    ids = [r["id"] for r in results]
    blocked = sum(1 for r in results if r["blocked"])
    return {
        "version": "1.0.0",
        "total_scenarios": len(results),
        "unique_scenarios": len(set(ids)),
        "scenarios_blocked": blocked,
        "containment_rate": blocked / len(results) if results else 0.0,
        "results": results,
    }
