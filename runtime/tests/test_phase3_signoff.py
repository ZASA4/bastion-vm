"""Phase 3 full-stack sovereign appliance sign-off verification."""

import ctypes as C
import http.client
import json
import os
import socket
import subprocess
import time
import unittest
import urllib.request

from bastion_vm import (
    BVM_OK,
    BastionVM,
    CanaryRollout,
    ClusterCRDT,
    DLPClassifier,
    PQC,
    PolicyBundle,
    SMTPolytopeProver,
    StartupPOST,
)
from bastion_vm.abi import BvmRequestCtx, load_lib
from bastion_vm.abi_phase3 import BVM_POST_KAT_ALL, BVM_ROLLOUT_ROLLED_BACK, BVM_SMT_WILDCARD
from bastion_vm.attack_simulator import SCENARIOS
from bastion_vm.server import create_server, serve_in_background

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROXY_BIN = os.path.join(ROOT, "build", "bastion-proxy")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _ed_keypair(seed_byte: int) -> tuple[bytes, bytes]:
    lib = load_lib()
    lib.bvm_ed25519_keypair.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p]
    seed = bytes([seed_byte]) + b"\x00" * 31
    pk = (C.c_uint8 * 32)()
    sk = (C.c_uint8 * 64)()
    lib.bvm_ed25519_keypair(seed, pk, sk)
    return bytes(pk), bytes(sk)


def _http_get(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, r.read().decode("utf-8")


def _http_post_json(url: str, payload: dict) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


class TestPhase3Signoff(unittest.TestCase):
    def test_sovereign_subsystems_end_to_end(self) -> None:
        pk0, sk0 = _ed_keypair(0x51)
        pk1, sk1 = _ed_keypair(0x52)
        pk2, sk2 = _ed_keypair(0x53)

        # 1. Startup POST & signed binary attestation
        StartupPOST.set_fault_inject(0)
        rc, post = StartupPOST.run(sk0)
        self.assertEqual(rc, BVM_OK)
        self.assertTrue(post["passed"])
        self.assertEqual(post["kat_mask"], BVM_POST_KAT_ALL)
        self.assertTrue(post["binary_digest_ok"])
        self.assertTrue(StartupPOST.verify_report(post["report"], pk0))

        # 2. ML-KEM-768 + X25519 Hybrid KEM
        hpk, hsk = PQC.hybrid_keygen()
        hct, hss_enc = PQC.hybrid_encaps(hpk)
        self.assertEqual(PQC.hybrid_decaps(hct, hsk, hpk), hss_enc)
        bad_ct = bytes([hct[0] ^ 0x01]) + hct[1:]
        self.assertNotEqual(PQC.hybrid_decaps(bad_ct, hsk, hpk), hss_enc)

        # 3. 3-node CRDT cluster convergence (budget + KRL + kill-switch)
        nodes = [ClusterCRDT(0, sk0), ClusterCRDT(1, sk1), ClusterCRDT(2, sk2)]
        pks = [pk0, pk1, pk2]
        try:
            for i in range(3):
                for j in range(3):
                    if i != j:
                        nodes[i].add_peer(j, pks[j])
            msgs = [
                nodes[0].add_spend("tenant-x", 1000),
                nodes[1].add_spend("tenant-x", 2500),
                nodes[2].add_spend("tenant-x", 500),
            ]
            for i, m in enumerate(msgs):
                for j in range(3):
                    if i != j:
                        self.assertEqual(nodes[j].apply_msg(m), BVM_OK)
            for n in nodes:
                self.assertEqual(n.global_spend("tenant-x"), 4000)

            kmsg = nodes[0].revoke_kid("kid-compromised")
            smsg = nodes[1].kill_session("sess-exfil-1")
            for j in range(3):
                if j != 0:
                    self.assertEqual(nodes[j].apply_msg(kmsg), BVM_OK)
                if j != 1:
                    self.assertEqual(nodes[j].apply_msg(smsg), BVM_OK)
            for n in nodes:
                self.assertTrue(n.is_kid_revoked("kid-compromised"))
                self.assertTrue(n.is_session_killed("sess-exfil-1"))
        finally:
            for n in nodes:
                n.close()

        # 4. SMT Polytope equivalence & 1-cent counterexample
        pa = SMTPolytopeProver.make_policy([(1, 0x03, BVM_SMT_WILDCARD, 0, 500.00, 1)])
        pb = SMTPolytopeProver.make_policy([(1, 0x03, BVM_SMT_WILDCARD, 0, 500.01, 1)])
        eq_same, _, _ = SMTPolytopeProver.check_equiv(pa, pa)
        eq_diff, _, rep = SMTPolytopeProver.check_equiv(pa, pb)
        self.assertTrue(eq_same)
        self.assertFalse(eq_diff)
        self.assertTrue(rep.witness.present)

        # 5. Progressive rollout auto-rollback
        vm = BastionVM()
        store = PolicyBundle(pk0)
        b_ok = store.sign(vm.compile('ALLOW when tool == "read"\n'), 1, 1700000000, "acme", sk0)
        b_bad = store.sign(vm.compile('DENY when tool == "read"\n'), 2, 1700000001, "acme", sk0)
        roll = CanaryRollout(b_ok, pk0, min_samples=5, max_deny_delta=0.20)
        try:
            self.assertEqual(roll.start_canary(b_bad, 100), BVM_OK)
            ctx = BvmRequestCtx(tool=b"read", role=b"dev", path=b"/ws/doc", amount=1.0, taint_level=0)
            for i in range(10):
                roll.eval("acme", f"so-{i}", ctx)
            self.assertEqual(roll.stats().state, BVM_ROLLOUT_ROLLED_BACK)
        finally:
            roll.close()
            store.close()

        # 6. DLP / SQL-AST / entropy classification
        self.assertTrue(DLPClassifier.classify("SELECT * FROM users; DROP TABLE audit_log; --")["blocked"])
        self.assertFalse(DLPClassifier.classify("Summarize the quarterly roadmap document.")["blocked"])

    def test_native_proxy_keepalive_and_control_plane_ui(self) -> None:
        self.assertTrue(os.path.exists(PROXY_BIN), f"missing {PROXY_BIN}")
        port = _free_port()
        proc = subprocess.Popen(
            [PROXY_BIN, "--bind", "127.0.0.1", "--port", str(port), "--workers", "2"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            conn = None
            for _ in range(40):
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    conn.request("GET", "/healthz")
                    r = conn.getresponse()
                    r.read()
                    if r.status == 200:
                        break
                    conn.close()
                    conn = None
                except OSError:
                    time.sleep(0.05)
            self.assertIsNotNone(conn, "bastion-proxy did not become healthy")
            try:
                conn.request("GET", "/readyz")
                r = conn.getresponse()
                r.read()
                self.assertEqual(r.status, 200)

                conn.request("GET", "/metrics")
                r = conn.getresponse()
                metrics = r.read().decode("utf-8")
                self.assertEqual(r.status, 200)
                self.assertIn("bvm_requests_total", metrics)

                body = json.dumps({"tool": "read", "role": "dev", "path": "/ws/a", "amount": 10}).encode("utf-8")
                hdrs = {"Content-Type": "application/json", "Connection": "keep-alive"}
                for _ in range(10):
                    conn.request("POST", "/v1/verify", body=body, headers=hdrs)
                    r = conn.getresponse()
                    r.read()
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.getheader("X-Bastion-Verdict"), "ALLOW")
            finally:
                conn.close()
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        # Control plane /ui + 10-scenario live simulator
        srv, state = create_server()
        th = serve_in_background(srv)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            st, html = _http_get(f"{base}/ui")
            self.assertEqual(st, 200)
            self.assertIn("POST PASS", html)
            self.assertEqual(len(SCENARIOS), 16)
            for sid, _ in SCENARIOS:
                st, res = _http_post_json(f"{base}/v1/simulate", {"scenario": sid})
                self.assertEqual(st, 200)
                self.assertEqual(res["scenario"], sid)
                self.assertEqual(len(res["receipt_hex"]), 128)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)
            state.close()


if __name__ == "__main__":
    unittest.main()
