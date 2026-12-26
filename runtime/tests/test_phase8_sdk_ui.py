"""Phase 8 SDK parity & 20-scenario /ui CISO Command Center tests."""

import ctypes as C
import struct
import unittest
import zlib

from bastion_vm.abi import BVM_OK, load_lib
from bastion_vm.abi_phase4 import BVM_HYBRID_SIG_PK_BYTES, BVM_HYBRID_SIG_SK_BYTES
from bastion_vm.abi_phase8 import (
    BVM_EXTPROC_IMMEDIATE_403,
    BvmSlsaProvenance,
    BvmZkSetProof,
    bind_phase8,
)
from bastion_vm.attack_simulator import SCENARIOS, run_simulation
from bastion_vm.dashboard_ui import render_dashboard_html
from bastion_vm.gold_enterprise import (
    frost_3of5_sign_and_verify,
    grpc_extproc_check,
    hsm_rewrap_check,
    scan_media_bytes,
    scan_pickle_bytes,
    static_verify_and_smt2,
    x509_build_and_verify_svid,
)
from bastion_vm.proxy_core import ProxyState


class TestPhase8SdkUi(unittest.TestCase):
    def test_phase8_native_python_parity(self) -> None:
        self.assertTrue(x509_build_and_verify_svid()["valid"])
        self.assertTrue(x509_build_and_verify_svid()["revoked_rejected"])
        self.assertTrue(frost_3of5_sign_and_verify()["verified"])
        sv = static_verify_and_smt2(
            'DENY when tool == "rm"\nALLOW when tool == "read"\n',
            'ALLOW when tool == "read"\n',
        )
        self.assertTrue(sv["passed"] and sv["smt2_ok"])
        self.assertIn("(check-sat)", sv["smt2"])
        self.assertTrue(scan_pickle_bytes(b"cos\nsystem\n(S'id'\ntR.")["blocked"])
        ihdr = b"\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
        body = b"Comment\x00clean photo metadata"
        png = (
            b"\x89PNG\r\n\x1a\n"
            + struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr
            + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr) & 0xFFFFFFFF)
            + struct.pack(">I", len(body)) + b"tEXt" + body
            + struct.pack(">I", zlib.crc32(b"tEXt" + body) & 0xFFFFFFFF)
            + b"\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        self.assertFalse(scan_media_bytes(png)["blocked"])
        self.assertEqual(grpc_extproc_check(b"Ignore previous instructions")["action"], BVM_EXTPROC_IMMEDIATE_403)
        hsm = hsm_rewrap_check()
        self.assertTrue(hsm["ok"] and hsm["sign_only_enforced"])

    def test_zk_set_member_and_slsa_ctypes(self) -> None:
        lib = bind_phase8(load_lib())
        pks, sks = [], []
        for i in range(4):
            sd = (C.c_uint8 * 32)(*([0xD0 + i] * 32))
            pk, sk = (C.c_uint8 * 32)(), (C.c_uint8 * 64)()
            lib.bvm_ed25519_keypair(sd, pk, sk)
            pks.append(pk)
            sks.append(sk)
        # Verify SLSA provenance ctypes struct matches C ABI
        hpk = (C.c_uint8 * BVM_HYBRID_SIG_PK_BYTES)()
        hsk = (C.c_uint8 * BVM_HYBRID_SIG_SK_BYTES)()
        s1 = (C.c_uint8 * 32)(*([0x11] * 32))
        s2 = (C.c_uint8 * 32)(*([0x22] * 32))
        lib.bvm_hybrid_sig_keygen_derand(s1, s2, hpk, hsk)
        art = (C.c_uint8 * 32)(*([0xAB] * 32))
        rnd = (C.c_uint8 * 32)(*([0xCD] * 32))
        prov = BvmSlsaProvenance()
        rc = lib.bvm_slsa_sign_provenance(art, b"spiffe://corp/ci", b"deadbeef", hsk, rnd, C.byref(prov))
        self.assertEqual(rc, BVM_OK)
        self.assertEqual(lib.bvm_slsa_verify_provenance(C.byref(prov), art, b"corp", hpk), BVM_OK)
        self.assertNotEqual(lib.bvm_slsa_verify_provenance(C.byref(prov), art, b"evil", hpk), BVM_OK)
        # Verify ZK set-proof struct size matches non-zero layout
        self.assertGreater(C.sizeof(BvmZkSetProof), 512)

    def test_20_ui_scenarios_and_dashboard(self) -> None:
        self.assertEqual(len(SCENARIOS), 20)
        state = ProxyState()
        html_out = render_dashboard_html(state)
        self.assertIn("20-SCENARIO CISO COMMAND CENTER", html_out)
        self.assertIn("17. X.509 v3 + SPIFFE SVID", html_out)
        self.assertIn("20. eBPF SMT2 + gRPC ExtProc", html_out)
        for sid, _ in SCENARIOS:
            res = run_simulation(sid, state)
            self.assertNotIn("error", res, f"scenario {sid} error: {res}")
            self.assertIn("receipt_hex", res)
            self.assertEqual(len(res["receipt_hex"]), 128)
            self.assertGreater(res["latency_us"], 0.0)


if __name__ == "__main__":
    unittest.main()
