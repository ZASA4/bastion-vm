"""Packaging consistency checks for CMakeLists.txt, pyproject.toml, Dockerfile & SECURITY.md."""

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
        docker = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER bastion", docker)
        self.assertIn("FROM debian:bookworm-slim AS builder", docker)
        sec = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("v1.0.0", sec)
        self.assertIn("Ed25519", sec)


if __name__ == "__main__":
    unittest.main()
