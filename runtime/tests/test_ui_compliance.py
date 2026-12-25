"""Tests for /ui dashboard, Prometheus /metrics, and SOC2/HIPAA/EU-AI-Act report."""

import json
import unittest
import urllib.request

from bastion_vm.server import create_server, serve_in_background


class TestUICompliance(unittest.TestCase):
    def setUp(self) -> None:
        self.srv, self.state = create_server()
        self.th = serve_in_background(self.srv)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.th.join(timeout=2)
        self.state.close()

    def _get(self, path: str) -> tuple[int, str, str]:
        with urllib.request.urlopen(self.base + path, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8"), resp.headers.get("Content-Type", "")

    def test_ui_metrics_and_compliance_report(self) -> None:
        # Generate one ledger entry first
        self.state.evaluate_chat({"messages": [{"role": "user", "content": "hi"}]})

        code, ui, ctype = self._get("/ui")
        self.assertEqual(code, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("BASTION-VM", ui)
        self.assertIn("v1.0.0", ui)
        self.assertNotIn("cdn.", ui)

        code, metrics, ctype = self._get("/metrics")
        self.assertEqual(code, 200)
        self.assertIn("bastion_vm_requests_total 1", metrics)
        self.assertIn("bastion_vm_policy_version 1", metrics)

        code, raw, _ = self._get("/v1/compliance/report")
        self.assertEqual(code, 200)
        rep = json.loads(raw)
        self.assertIn("SOC2", rep["frameworks"])
        self.assertIn("HIPAA", rep["frameworks"])
        self.assertIn("EU_AI_ACT", rep["frameworks"])
        self.assertEqual(len(rep["anchor"]["merkle_root"]), 64)

        code, html_rep, ctype = self._get("/v1/compliance/report?format=html")
        self.assertEqual(code, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("SOC2", html_rep)


if __name__ == "__main__":
    unittest.main()
