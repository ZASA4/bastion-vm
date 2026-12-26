"""Tests for standalone bastion-vm, bastion-proxy binaries, Python CLI & Rust/Go FFI bindings."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NATIVE_BIN = ROOT / "build" / "bastion-vm"
PROXY_BIN = ROOT / "build" / "bastion-proxy"


class TestNativeAndPythonCLI(unittest.TestCase):
    def test_native_cli_commands(self) -> None:
        self.assertTrue(NATIVE_BIN.exists(), "build/bastion-vm missing")
        self.assertTrue(PROXY_BIN.exists(), "build/bastion-proxy missing")
        self.assertEqual(
            subprocess.run([str(NATIVE_BIN), "--version"], capture_output=True, text=True, check=True).stdout.strip(),
            "bastion-vm v1.0.0",
        )
        self.assertEqual(
            subprocess.run([str(PROXY_BIN), "--version"], capture_output=True, text=True, check=True).stdout.strip(),
            "bastion-proxy v1.0.0",
        )
        self.assertIn("PASS", subprocess.run([str(NATIVE_BIN), "--self-test"], capture_output=True, text=True, check=True).stdout)
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--verify-ledger"], capture_output=True, text=True, check=True).stdout)["ledger_verified"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--verify-license"], capture_output=True, text=True, check=True).stdout)["license_verified"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--check-temporal"], capture_output=True, text=True, check=True).stdout)["temporal_blocked"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--check-ssrf", "http://169.254.169.254/latest"], capture_output=True, text=True, check=True).stdout)["blocked"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--verify-bundle"], capture_output=True, text=True, check=True).stdout)["bundle_verified"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--verify-consistency", "7", "16"], capture_output=True, text=True, check=True).stdout)["consistent"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--shamir-demo"], capture_output=True, text=True, check=True).stdout)["shamir_3of5_verified"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--serve-native"], capture_output=True, text=True, check=True).stdout)["native_proxy_ready"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--post"], capture_output=True, text=True, check=True).stdout)["post_passed"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--pqc-demo"], capture_output=True, text=True, check=True).stdout)["pqc_hybrid_kem_verified"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--smt-equiv"], capture_output=True, text=True, check=True).stdout)["smt_counterexample_found"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--dlp-scan", "DROP TABLE users; --"], capture_output=True, text=True, check=True).stdout)["blocked"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--post-full"], capture_output=True, text=True, check=True).stdout)["post_full_passed"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--zk-demo"], capture_output=True, text=True, check=True).stdout)["zk_range_verified"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--jit-bench"], capture_output=True, text=True, check=True).stdout)["equivalent"])
        for pk in ("pci", "hipaa", "cnsa2", "eu_ai"):
            self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--compliance-check", pk], capture_output=True, text=True, check=True).stdout)["conflict_free"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--dst-quick"], capture_output=True, text=True, check=True).stdout)["dst_quick_ok"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--forensic-verify"], capture_output=True, text=True, check=True).stdout)["forensic_verified"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--tls-serve"], capture_output=True, text=True, check=True).stdout)["tls13_proxy_ready"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--verify-x509"], capture_output=True, text=True, check=True).stdout)["x509_chain_verified"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--frost-demo"], capture_output=True, text=True, check=True).stdout)["frost_3of5_verified"])
        self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--hsm-rewrap-demo"], capture_output=True, text=True, check=True).stdout)["hsm_rewrap_verified"])
        smt2 = subprocess.run([str(NATIVE_BIN), "--export-smt2"], capture_output=True, text=True, check=True).stdout
        self.assertIn("(set-logic QF_LIRA)", smt2)
        self.assertIn("(check-sat)", smt2)

        with tempfile.TemporaryDirectory() as tmp:
            mp = os.path.join(tmp, "bad.pdf")
            Path(mp).write_bytes(b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (1) >> >> endobj\n")
            self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--scan-media", mp], capture_output=True, text=True, check=True).stdout)["blocked"])
            pkp = os.path.join(tmp, "bad.pkl")
            Path(pkp).write_bytes(b"cos\nsystem\n(S'id'\ntR.")
            self.assertTrue(json.loads(subprocess.run([str(NATIVE_BIN), "--scan-model", pkp], capture_output=True, text=True, check=True).stdout)["blocked"])
            pa = os.path.join(tmp, "a.pol")
            pb = os.path.join(tmp, "b.pol")
            Path(pa).write_text('ALLOW when tool == "read" and amount <= 100\n', encoding="utf-8")
            Path(pb).write_text('ALLOW when tool == "read" and amount <= 50\n', encoding="utf-8")
            ev = subprocess.run([str(NATIVE_BIN), "--eval-policy", pa, "read", "dev", "/", "20", "0"], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(ev.stdout)["verdict"], "ALLOW")
            df = subprocess.run([str(NATIVE_BIN), "--diff-policy", pa, pb], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(df.stdout)["relation"], 1)

    def test_ffi_binding_symbol_parity(self) -> None:
        hdr = (ROOT / "core" / "include" / "bastion_vm.h").read_text(encoding="utf-8")
        for inc in ("bvm_kms.h", "bvm_wal.h", "bvm_temporal.h", "bvm_hierarchy.h", "bvm_schema.h",
                    "bvm_ssrf.h", "bvm_wire.h", "bvm_cache.h", "bvm_net_proxy.h", "bvm_siem.h",
                    "bvm_stream_vault.h", "bvm_pqc.h", "bvm_tunnel.h", "bvm_post.h",
                    "bvm_cluster.h", "bvm_rollout.h", "bvm_smt_prover.h", "bvm_dlp.h"):
            self.assertIn(inc, hdr)
        rs = (ROOT / "bindings" / "rust" / "bastion_vm.rs").read_text(encoding="utf-8")
        go = (ROOT / "bindings" / "go" / "bastion_vm.go").read_text(encoding="utf-8")
        for sym in ("bvm_version", "bvm_abi_version", "bvm_platform_caps", "bvm_ssrf_check",
                    "bvm_sha256", "bvm_sha3_256"):
            self.assertIn(sym, rs)
            self.assertIn(sym, go)

    def test_python_cli(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(ROOT / "runtime")}
        r = subprocess.run([sys.executable, "-m", "bastion_vm.cli", "--self-test"], capture_output=True, text=True, check=True, env=env)
        self.assertIn("PASS", r.stdout)
        cr = subprocess.run([sys.executable, "-m", "bastion_vm.cli", "--compliance-report"], capture_output=True, text=True, check=True, env=env)
        self.assertIn("SOC2", json.loads(cr.stdout)["frameworks"])


if __name__ == "__main__":
    unittest.main()
