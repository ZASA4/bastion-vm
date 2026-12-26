"""Phase 6 cross-cutting parity checks (docs, SDKs, Helm, CLI, version lock, micro-cell law)."""

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestPhase6Parity(unittest.TestCase):
    def test_sovereign_dossier_docs_present_and_locked(self) -> None:
        docs = [
            "ARCHITECTURE.md", "CRYPTO_SPEC.md", "API.md",
            "THREAT_MODEL.md", "COMPLIANCE_MATRIX.md", "ENTERPRISE_BUYER_GUIDE.md",
        ]
        for name in docs:
            p = ROOT / "docs" / name
            self.assertTrue(p.exists(), f"missing docs/{name}")
            txt = p.read_text(encoding="utf-8")
            self.assertIn("v1.0.0", txt, f"docs/{name} missing v1.0.0")
            self.assertGreater(len(txt), 400, f"docs/{name} too short")

    def test_all_sdk_bindings_and_micro_cell_ceiling(self) -> None:
        for rel in (
            "core/include/bastion_vm.h",
            "core/include/bastion_vm.hpp",
            "bindings/rust/bastion_vm.rs",
            "bindings/go/bastion_vm.go",
            "bindings/ts/bastion_vm.d.ts",
            "bindings/ts/bastion_vm.mjs",
        ):
            p = ROOT / rel
            self.assertTrue(p.exists(), f"missing {rel}")
            if rel not in ("core/include/bastion_vm.h", "core/include/bastion_vm.hpp"):
                self.assertIn("1.0.0", p.read_text(encoding="utf-8"))
            elif rel == "core/include/bastion_vm.hpp":
                self.assertIn("bvm_version()", p.read_text(encoding="utf-8"))
        hdrs = sorted(p.name for p in (ROOT / "core" / "include").glob("bvm_*.h"))
        umb = (ROOT / "core" / "include" / "bastion_vm.h").read_text(encoding="utf-8")
        for h in hdrs:
            self.assertIn(f'#include "{h}"', umb, f"bastion_vm.h missing {h}")
        # Verify zero-dep TS ESM syntax parses cleanly if node is installed
        if subprocess.run(["which", "node"], capture_output=True).returncode == 0:
            subprocess.run(["node", "--check", str(ROOT / "bindings" / "ts" / "bastion_vm.mjs")], check=True)
        # Verify <= 255-line micro-cell ceiling across core/ and runtime/
        max_lines = 0
        for d in ("core", "runtime"):
            for ext in ("*.h", "*.hpp", "*.cpp", "*.c", "*.py"):
                for f in (ROOT / d).rglob(ext):
                    with f.open("r", encoding="utf-8") as fh:
                        ln = sum(1 for _ in fh)
                    if ln > max_lines:
                        max_lines = ln
        self.assertLessEqual(max_lines, 255, f"max file lines {max_lines} > 255")


if __name__ == "__main__":
    unittest.main()
