"""Packaging consistency checks for CMakeLists.txt, Dockerfile, systemd, k8s & pyproject.toml."""

import subprocess
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestPackaging(unittest.TestCase):
    def test_pyproject_version_lock(self) -> None:
        with open(ROOT / "pyproject.toml", "rb") as f:
            data = tomllib.load(f)
        self.assertEqual(data["project"]["name"], "bastion-vm")
        self.assertEqual(data["project"]["version"], "1.0.0")
        self.assertEqual(data["project"]["dependencies"], [])

    def test_cmake_flags_and_dockerfile_non_root(self) -> None:
        cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        for flag in ("-Wall", "-Wextra", "-Werror", "-Wshadow", "-Wformat=2", "-Wnull-dereference"):
            self.assertIn(flag, cmake)
        for tgt in ("bastion-proxy", "core/crypto/ed25519_batch.cpp", "core/net/event_loop.cpp",
                    "core/ledger/siem_exporter.cpp", "core/crypto/mlkem768.cpp",
                    "core/net/pq_noise_tunnel.cpp", "core/net/cluster_gossip.cpp",
                    "core/vm/smt_polytope.cpp", "core/pii/dlp_classifier.cpp"):
            self.assertIn(tgt, cmake)
        docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER bastion", docker)
        self.assertIn("bastion-proxy", docker)
        self.assertIn("FROM debian:bookworm-slim AS builder", docker)
        svc = (ROOT / "deploy" / "bastion-proxy.service").read_text(encoding="utf-8")
        for opt in ("NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "MemoryMax=512M"):
            self.assertIn(opt, svc)
        k8s = (ROOT / "deploy" / "k8s-deployment.yaml").read_text(encoding="utf-8")
        for opt in ("readOnlyRootFilesystem: true", "runAsNonRoot: true", 'drop: ["ALL"]', "/health"):
            self.assertIn(opt, k8s)
        sec = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("v1.0.0", sec)
        self.assertIn("Ed25519", sec)

        # Verify 100% source parity between Makefile LIB_SRCS and CMakeLists.txt
        mk = (ROOT / "Makefile").read_text(encoding="utf-8")
        for line in mk.splitlines():
            s = line.strip().rstrip("\\").strip()
            if s.startswith("core/") and s.endswith(".cpp") and "/tests/" not in s and "/cli/" not in s and "/bench/" not in s:
                self.assertIn(s, cmake, f"CMakeLists.txt missing {s}")

        # Verify Helm chart & hardened deployment template
        chart = (ROOT / "deploy" / "helm" / "bastion-vm" / "Chart.yaml").read_text(encoding="utf-8")
        self.assertIn("version: 1.0.0", chart)
        self.assertIn('appVersion: "1.0.0"', chart)
        dep = (ROOT / "deploy" / "helm" / "bastion-vm" / "templates" / "deployment.yaml").read_text(encoding="utf-8")
        for opt in ("seccompProfile:", "RuntimeDefault", "readOnlyRootFilesystem:", 'drop: ["ALL"]'):
            self.assertIn(opt, dep)

        # Verify air-gapped installer syntax
        sh = ROOT / "deploy" / "airgap-install.sh"
        self.assertTrue(sh.exists())
        subprocess.run(["bash", "-n", str(sh)], check=True)


if __name__ == "__main__":
    unittest.main()
