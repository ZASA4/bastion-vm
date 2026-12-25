"""Phase 3 Python <-> C++20 SDK parity tests."""

import ctypes as C
import unittest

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
from bastion_vm.abi_phase3 import BVM_ERR_POST_FAILED, BVM_POST_KAT_ALL, BVM_POST_KAT_MLKEM768, BVM_ROLLOUT_ROLLED_BACK, BVM_SMT_WILDCARD


def _ed_keypair(seed_byte: int) -> tuple[bytes, bytes]:
    lib = load_lib()
    lib.bvm_ed25519_keypair.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p]
    seed = bytes([seed_byte]) + b"\x00" * 31
    pk = (C.c_uint8 * 32)()
    sk = (C.c_uint8 * 64)()
    lib.bvm_ed25519_keypair(seed, pk, sk)
    return bytes(pk), bytes(sk)


class TestPhase3SDK(unittest.TestCase):
    def test_pqc_mlkem768_and_hybrid(self):
        self.assertEqual(
            PQC.sha3_256(b"abc").hex(),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        )
        pk, sk = PQC.mlkem768_keygen()
        ct, ss_enc = PQC.mlkem768_encaps(pk)
        ss_dec = PQC.mlkem768_decaps(ct, sk)
        self.assertEqual(ss_enc, ss_dec)
        bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
        self.assertNotEqual(PQC.mlkem768_decaps(bad_ct, sk), ss_enc)

        hpk, hsk = PQC.hybrid_keygen()
        hct, hss1 = PQC.hybrid_encaps(hpk)
        hss2 = PQC.hybrid_decaps(hct, hsk, hpk)
        self.assertEqual(hss1, hss2)

    def test_startup_post_and_fault_inject(self):
        pk, sk = _ed_keypair(0x21)
        StartupPOST.set_fault_inject(0)
        rc, info = StartupPOST.run(sk)
        self.assertEqual(rc, BVM_OK)
        self.assertTrue(info["passed"])
        self.assertEqual(info["kat_mask"], BVM_POST_KAT_ALL)
        self.assertTrue(info["binary_digest_ok"])
        self.assertTrue(StartupPOST.verify_report(info["report"], pk))

        StartupPOST.set_fault_inject(BVM_POST_KAT_MLKEM768)
        frc, finfo = StartupPOST.run(sk)
        StartupPOST.set_fault_inject(0)
        self.assertEqual(frc, BVM_ERR_POST_FAILED)
        self.assertFalse(finfo["passed"])

    def test_cluster_crdt_and_rollout(self):
        pk0, sk0 = _ed_keypair(0x31)
        pk1, sk1 = _ed_keypair(0x32)
        n0 = ClusterCRDT(0, sk0)
        n1 = ClusterCRDT(1, sk1)
        try:
            n0.add_peer(1, pk1)
            n1.add_peer(0, pk0)
            m0 = n0.add_spend("acme", 1200)
            m1 = n1.add_spend("acme", 800)
            self.assertEqual(n0.apply_msg(m1), BVM_OK)
            self.assertEqual(n1.apply_msg(m0), BVM_OK)
            self.assertEqual(n0.global_spend("acme"), 2000)
            self.assertEqual(n1.global_spend("acme"), 2000)
            mk = n0.kill_session("s-99")
            self.assertEqual(n1.apply_msg(mk), BVM_OK)
            self.assertTrue(n1.is_session_killed("s-99"))
        finally:
            n0.close()
            n1.close()

        vm = BastionVM()
        store = PolicyBundle(pk0)
        b1 = store.sign(vm.compile('ALLOW when tool == "read"\n'), 1, 1700000000, "acme", sk0)
        b2 = store.sign(vm.compile('DENY when tool == "read"\n'), 2, 1700000001, "acme", sk0)
        roll = CanaryRollout(b1, pk0, min_samples=5, max_deny_delta=0.2)
        try:
            self.assertEqual(roll.start_canary(b2, 100), BVM_OK)
            ctx = BvmRequestCtx(tool=b"read", role=b"dev", path=b"/ws/a", amount=1.0, taint_level=0)
            for i in range(10):
                roll.eval("acme", f"r-{i}", ctx)
            self.assertEqual(roll.stats().state, BVM_ROLLOUT_ROLLED_BACK)
        finally:
            roll.close()
            store.close()

    def test_smt_prover_and_dlp(self):
        pa = SMTPolytopeProver.make_policy([(1, 0x03, BVM_SMT_WILDCARD, 0, 500, 1)])
        pb = SMTPolytopeProver.make_policy([(1, 0x03, BVM_SMT_WILDCARD, 0, 500.01, 1)])
        eq, cells, rep = SMTPolytopeProver.check_equiv(pa, pb)
        self.assertFalse(eq)
        self.assertGreater(cells, 0)
        self.assertTrue(rep.witness.present)

        pr = SMTPolytopeProver.make_policy([
            (1, 0x07, BVM_SMT_WILDCARD, 0, 500, 1),
            (1, 0x03, BVM_SMT_WILDCARD, 10, 100, 1),
        ])
        self.assertEqual(SMTPolytopeProver.find_redundant(pr), [1])

        sql_r = DLPClassifier.classify("SELECT * FROM t; DROP TABLE users; --")
        self.assertTrue(sql_r["blocked"])
        self.assertEqual(sql_r["category"], "sql_ast_danger")
        clean_r = DLPClassifier.classify("Write a brief summary of today's standup meeting.")
        self.assertFalse(clean_r["blocked"])
        self.assertGreaterEqual(DLPClassifier.shannon_entropy("Ab9$kLm2#pQr7@xYz4&wVn8!cDf6*jHg"), 4.5)


if __name__ == "__main__":
    unittest.main()
