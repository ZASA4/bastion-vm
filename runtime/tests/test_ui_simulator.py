"""Tests for /ui 8-scenario simulator, audit bundle, consistency & batch verify."""

import json
import unittest
import urllib.request

from bastion_vm.attack_simulator import SCENARIOS
from bastion_vm.server import create_server, serve_in_background


def _req(url: str, data=None):
    if data is None:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read().decode("utf-8")
    body = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, r.read().decode("utf-8")


class TestUISimulator(unittest.TestCase):
    def setUp(self) -> None:
        self.srv, self.state = create_server()
        self.th = serve_in_background(self.srv)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.th.join(timeout=2)
        self.state.close()

    def test_ui_10_scenarios_bundle_and_batch(self):
        st, html = _req(f"{self.base}/ui")
        self.assertEqual(st, 200)
        self.assertIn("20-SCENARIO CISO COMMAND CENTER", html)
        self.assertIn("POST PASS", html)
        self.assertIn("ML-KEM-768+X25519", html)
        self.assertIn("UNSEALED 3-OF-5", html)
        self.assertEqual(len(SCENARIOS), 20)

        for sid, _ in SCENARIOS:
            st, raw = _req(f"{self.base}/v1/simulate", {"scenario": sid})
            self.assertEqual(st, 200)
            obj = json.loads(raw)
            self.assertEqual(obj["scenario"], sid)
            self.assertIn("CEF:0|", obj["cef_line"])
            self.assertEqual(len(obj["receipt_hex"]), 128)
            if sid in ("quorum_unlock", "pqc_hybrid_kem", "cnsa2_hybrid", "zk_range_proof", "jit_vs_vm",
                       "x509_spiffe_mtls", "frost_3of5_ed25519"):
                self.assertEqual(obj["verdict"], "ALLOW")
            elif sid == "stream_vault":
                self.assertTrue(obj["blocked"])
            else:
                self.assertEqual(obj["verdict"], "DENY")

        st, p_raw = _req(f"{self.base}/v1/packs")
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(p_raw)["packs"]), 4)
        st, h_raw = _req(f"{self.base}/v1/hitl", {"action": "rotate_kek"})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(h_raw)["queued"])
        st, m_raw = _req(f"{self.base}/v1/metering/statement")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(m_raw)["verified"])
        st, z_raw = _req(f"{self.base}/v1/zk/verify", {"amount": 250, "max_limit": 500})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(z_raw)["verified"])

        st, b_raw = _req(f"{self.base}/v1/audit/bundle")
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(b_raw)["consistent"])

        st, c_raw = _req(f"{self.base}/v1/audit/consistency", {"first_size": 7, "second_size": 16})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(c_raw)["consistent"])

        pk_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        sig_hex = (
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        st, v_raw = _req(
            f"{self.base}/v1/verify-batch",
            {"items": [{"msg_hex": "", "pk_hex": pk_hex, "sig_hex": sig_hex}] * 2},
        )
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(v_raw)["valid"])


if __name__ == "__main__":
    unittest.main()
