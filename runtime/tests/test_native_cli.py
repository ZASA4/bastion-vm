"""Tests for standalone native C++20 CLI binary and Python CLI."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NATIVE_BIN = ROOT / "build" / "bastion-vm"


class TestNativeAndPythonCLI(unittest.TestCase):
    def test_native_cli_commands(self) -> None:
        self.assertTrue(NATIVE_BIN.exists(), "build/bastion-vm missing")
        ver = subprocess.run([str(NATIVE_BIN), "--version"], capture_output=True, text=True, check=True)
        self.assertEqual(ver.stdout.strip(), "bastion-vm v1.0.0")
        st = subprocess.run([str(NATIVE_BIN), "--self-test"], capture_output=True, text=True, check=True)
        self.assertIn("PASS", st.stdout)
        lg = subprocess.run([str(NATIVE_BIN), "--verify-ledger"], capture_output=True, text=True, check=True)
        self.assertTrue(json.loads(lg.stdout)["ledger_verified"])
        lc = subprocess.run([str(NATIVE_BIN), "--verify-license"], capture_output=True, text=True, check=True)
        self.assertTrue(json.loads(lc.stdout)["license_verified"])

        with tempfile.TemporaryDirectory() as tmp:
            pa = os.path.join(tmp, "a.pol")
            pb = os.path.join(tmp, "b.pol")
            with open(pa, "w", encoding="utf-8") as f:
                f.write('ALLOW when tool == "read" and amount <= 100\n')
            with open(pb, "w", encoding="utf-8") as f:
                f.write('ALLOW when tool == "read" and amount <= 50\n')
            ev = subprocess.run(
                [str(NATIVE_BIN), "--eval-policy", pa, "read", "dev", "/", "20", "0"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(json.loads(ev.stdout)["verdict"], "ALLOW")
            df = subprocess.run(
                [str(NATIVE_BIN), "--diff-policy", pa, pb],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(json.loads(df.stdout)["relation"], 1)

    def test_python_cli(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(ROOT / "runtime")}
        r = subprocess.run(
            [sys.executable, "-m", "bastion_vm.cli", "--self-test"],
            capture_output=True, text=True, check=True, env=env,
        )
        self.assertIn("PASS", r.stdout)
        cr = subprocess.run(
            [sys.executable, "-m", "bastion_vm.cli", "--compliance-report"],
            capture_output=True, text=True, check=True, env=env,
        )
        self.assertIn("SOC2", json.loads(cr.stdout)["frameworks"])


if __name__ == "__main__":
    unittest.main()
