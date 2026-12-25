"""Phase 2 Python SDK parity verification across all new C++20 subsystems."""

import tempfile
import unittest
from pathlib import Path

from bastion_vm import (
    BVM_OK,
    BVM_VERDICT_DENY,
    BatchEd25519,
    EncryptedWAL,
    IdempotencyCache,
    KMSKeyring,
    PolicyHierarchy,
    SchemaLinearGuard,
    SIEMExporter,
    SSRFEgressGuard,
    StreamVault,
    TemporalMTL,
    WireParser,
    X25519,
)
from bastion_vm.abi_phase2 import BVM_ERR_REPLAY_CONFLICT, BVM_ERR_REVOKED, BVM_ERR_SCHEMA, BVM_ERR_SEALED, BVM_ERR_SSRF, BVM_ERR_TEMPORAL


class TestPhase2SDK(unittest.TestCase):
    def test_x25519_and_batch_ed25519(self):
        a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        self.assertEqual(X25519.dh(a, X25519.pubkey(b)), X25519.dh(b, X25519.pubkey(a)))
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(BatchEd25519.verify_batch([b"", b""], [pk, pk], [sig, sig]), BVM_OK)

    def test_stream_vault_and_kms_and_wal(self):
        sv = StreamVault(b"\x11" * 32, "py-sv")
        red = sv.redact_stream(["key=sk-py", "secret1234567890 ok"])
        self.assertNotIn("sk-pysecret1234567890", red)
        rest = sv.restore_stream([red[:10], red[10:]])
        self.assertEqual(rest, "key=sk-pysecret1234567890 ok")
        sv.close()

        kms = KMSKeyring()
        shares = kms.init_shamir(b"\x22" * 32, 3, 5, b"\x33" * 32)
        st, kid1, sig1 = kms.sign(b"receipt")
        self.assertEqual((st, kid1), (BVM_OK, "v1"))
        kms.seal()
        self.assertTrue(kms.is_sealed())
        self.assertEqual(kms.sign(b"x")[0], BVM_ERR_SEALED)
        kms.unseal_share(shares[0])
        kms.unseal_share(shares[2])
        self.assertEqual(kms.unseal_share(shares[4]), BVM_OK)
        kms.rotate("v2")
        self.assertEqual(kms.verify("v1", b"receipt", sig1), BVM_OK)
        kms.revoke("v1")
        self.assertEqual(kms.verify("v1", b"receipt", sig1), BVM_ERR_REVOKED)
        kms.close()

        with tempfile.TemporaryDirectory() as td:
            wal = EncryptedWAL(str(Path(td) / "audit.wal"), b"\x44" * 32)
            for i in range(10):
                st, seq, _ = wal.append(f"ev-{i}".encode())
                self.assertEqual((st, seq), (BVM_OK, i))
            # Derive signer sk/pk via core lib
            import ctypes as C
            from bastion_vm import load_lib
            seed = (C.c_uint8 * 32)(*([0x55] * 32))
            pk, sk = (C.c_uint8 * 32)(), (C.c_uint8 * 64)()
            load_lib().bvm_ed25519_keypair(seed, pk, sk)
            st, bnd = wal.export_bundle(3, 10, bytes(sk))
            self.assertEqual(st, BVM_OK)
            self.assertEqual(wal.verify_bundle(bnd, bytes(pk)), BVM_OK)
            wal.close()

    def test_guardrails_cache_siem(self):
        mtl = TemporalMTL()
        mtl.add_require_between("fin_transfer", "quorum_approved", "web_fetch", 5000)
        self.assertEqual(mtl.step("web_fetch", 100)[0], BVM_OK)
        self.assertEqual(mtl.step("fin_transfer", 200)[0], BVM_ERR_TEMPORAL)
        found, _, steps = mtl.find_counterexample([("s", "web_fetch"), ("web_fetch", "fin_transfer")], "s")
        self.assertTrue(found)
        self.assertEqual(steps, ["s", "web_fetch", "fin_transfer"])

        h = PolicyHierarchy()
        h.set_tier_dsl(0, 'DENY when tool == "shell"\nALLOW when tool == "read"\n')
        h.set_tier_dsl(1, 'ALLOW when tool == "shell"\n')
        self.assertEqual(h.eval("shell")[1], BVM_VERDICT_DENY)
        self.assertTrue(PolicyHierarchy.verify_monotonic('DENY when tool == "shell"\n', 'ALLOW when tool == "shell"\n')[1])

        sc = SchemaLinearGuard()
        sc.add_prop("amount", 4, True, min_val=0.0)
        sc.add_prop("fee", 4, True, min_val=0.0)
        sc.add_linear([("amount", 1.0), ("fee", 1.0)], 500.0)
        self.assertEqual(sc.validate('{"amount":400,"fee":50}')[0], BVM_OK)
        self.assertEqual(sc.validate('{"amount":480,"fee":50}')[0], BVM_ERR_SCHEMA)

        ssrf = SSRFEgressGuard()
        self.assertEqual(ssrf.check("http://169.254.169.254/latest"), BVM_ERR_SSRF)
        self.assertEqual(ssrf.check("https://api.openai.com/v1/models"), BVM_OK)

        st, prov, stream, model, tools = WireParser.parse('{"model":"gpt-4o","stream":true,"messages":[]}')
        self.assertEqual((st, prov, stream, model, tools), (BVM_OK, 1, True, "gpt-4o", []))

        ic = IdempotencyCache(b"\x66" * 32, b"\x01" * 32)
        ic.commit_idemp("t1", "k1", b"a", 100, 60, 0)
        self.assertEqual(ic.check_idemp("t1", "k1", b"b", 105)[0], BVM_ERR_REPLAY_CONFLICT)
        ic.put_response("t1", b"p", b"secret-ans", 100, 60)
        self.assertEqual(ic.get_response("t1", b"p", 105)[1], b"secret-ans")
        self.assertNotEqual(ic.get_response("t2", b"p", 105)[0], BVM_OK)
        ic.close()

        cef = SIEMExporter.format_cef(1700000000, 9, 1, "t1", "e1", "ssrf", "fetch", "a\r\nb")
        self.assertNotIn("\n", cef)
        self.assertIn("CEF:0|", cef)
        sig = SIEMExporter.sign_webhook(b"\x77" * 32, cef.encode())
        self.assertTrue(sig.startswith("sha256="))


if __name__ == "__main__":
    unittest.main()
