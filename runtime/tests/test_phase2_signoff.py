"""Phase 2 full-stack enterprise sign-off suite."""

import concurrent.futures
import json
import subprocess
import tempfile
import unittest
import urllib.request
from pathlib import Path

from bastion_vm import (
    BVM_OK,
    EncryptedWAL,
    KMSKeyring,
    SSRFEgressGuard,
    StreamVault,
    TemporalMTL,
    load_lib,
)
from bastion_vm.abi_phase2 import BVM_ERR_REVOKED, BVM_ERR_SEALED, BVM_ERR_SSRF, BVM_ERR_TEMPORAL
from bastion_vm.attack_simulator import SCENARIOS
from bastion_vm.server import create_server, serve_in_background

ROOT = Path(__file__).resolve().parents[2]


class TestPhase2Signoff(unittest.TestCase):
    def test_phase2_end_to_end_signoff(self) -> None:
        # 1. Shamir 3-of-5 seal/unseal + KMS rotation + KRL revocation
        kms = KMSKeyring()
        shares = kms.init_shamir(b"\x99" * 32, 3, 5, b"\xaa" * 32)
        st, kid1, sig1 = kms.sign(b"signoff-receipt")
        self.assertEqual((st, kid1), (BVM_OK, "v1"))
        kms.seal()
        self.assertEqual(kms.sign(b"x")[0], BVM_ERR_SEALED)
        kms.unseal_share(shares[1])
        kms.unseal_share(shares[2])
        self.assertEqual(kms.unseal_share(shares[4]), BVM_OK)
        kms.rotate("v2")
        self.assertEqual(kms.verify("v1", b"signoff-receipt", sig1), BVM_OK)
        kms.revoke("v1")
        self.assertEqual(kms.verify("v1", b"signoff-receipt", sig1), BVM_ERR_REVOKED)
        kms.close()

        # 2. Streaming split-chunk vault redaction/restore
        sv = StreamVault(b"\x88" * 32, "signoff-sv")
        sec = "sk-signoffSecret1234567890"
        red = sv.redact_stream([sec[:7], sec[7:] + " tail"])
        self.assertNotIn(sec, red)
        self.assertEqual(sv.restore_stream([red[:8], red[8:]]), f"{sec} tail")
        sv.close()

        # 3. WAL torn-tail crash recovery + RFC 6962 consistency proof
        with tempfile.TemporaryDirectory() as td:
            wp = Path(td) / "signoff.wal"
            wal = EncryptedWAL(str(wp), b"\x77" * 32)
            for i in range(16):
                wal.append(f"entry-{i}".encode())
            wal.close()
            with open(wp, "ab") as f:
                f.write(b"BWAL\x20\x00\x00\x00partial")
            wal = EncryptedWAL(str(wp), b"\x77" * 32)
            rc, cnt, trunc, _ = wal.recover()
            self.assertEqual((rc, cnt, trunc), (BVM_OK, 16, 15))
            import ctypes as C
            seed = (C.c_uint8 * 32)(*([0x42] * 32))
            pk, sk = (C.c_uint8 * 32)(), (C.c_uint8 * 64)()
            load_lib().bvm_ed25519_keypair(seed, pk, sk)
            st_b, bnd = wal.export_bundle(7, 16, bytes(sk))
            self.assertEqual(st_b, BVM_OK)
            self.assertEqual(wal.verify_bundle(bnd, bytes(pk)), BVM_OK)
            wal.close()

        # 4. MTL cross-turn + SSRF blocking
        mtl = TemporalMTL()
        mtl.add_require_between("wire", "quorum", "web_fetch", 5000)
        mtl.step("web_fetch", 10)
        self.assertEqual(mtl.step("wire", 50)[0], BVM_ERR_TEMPORAL)
        self.assertEqual(SSRFEgressGuard().check("http://169.254.169.254/latest"), BVM_ERR_SSRF)

        # 5. Live /ui + 24 concurrent /v1/simulate requests across all 8 scenarios
        srv, state = create_server()
        th = serve_in_background(srv)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with urllib.request.urlopen(f"{base}/ui", timeout=5) as r:
                self.assertEqual(r.status, 200)

            def hit(i: int) -> bool:
                sid = SCENARIOS[i % len(SCENARIOS)][0]
                body = json.dumps({"scenario": sid}).encode()
                req = urllib.request.Request(f"{base}/v1/simulate", data=body, headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    obj = json.loads(resp.read().decode())
                    return resp.status == 200 and len(obj["receipt_hex"]) == 128

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                results = list(ex.map(hit, range(24)))
            self.assertTrue(all(results))
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)
            state.close()

        # 6. Native bastion-proxy binary version lock
        ver = subprocess.run([str(ROOT / "build" / "bastion-proxy"), "--version"], capture_output=True, text=True, check=True)
        self.assertEqual(ver.stdout.strip(), "bastion-proxy v1.0.0")


if __name__ == "__main__":
    unittest.main()
