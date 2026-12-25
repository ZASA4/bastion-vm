"""Tests for JSON-RPC 2.0 MCP Firewall with Caps, Quorum, IFC & CoW rollback."""

import os
import tempfile
import time
import unittest

from bastion_vm.abi import BVM_OK
from bastion_vm.governance import CapabilityTokens, ed25519_keypair
from bastion_vm.mcp_firewall import MCPFirewall


class TestMCPFirewall(unittest.TestCase):
    def test_caps_quorum_ifc_cow_and_sandbox(self) -> None:
        pk, sk = ed25519_keypair(bytes([0x21]) * 32)
        with tempfile.TemporaryDirectory() as ws:
            fp = os.path.join(ws, "state.txt")
            with open(fp, "w", encoding="utf-8") as f:
                f.write("clean-state")

            fw = MCPFirewall(pk, sk, ws)
            try:
                now = int(time.time())
                ct = CapabilityTokens()
                c0 = ct.caveat("coder", "fs_read,fs_write,exec_safe", ws, 100.0, now + 600, False)
                t0 = ct.mint(c0, bytes([0x11]) * 32, sk)
                c1 = ct.caveat("coder", "fs_write,exec_safe", ws, 20.0, now + 300, True)
                st, t1 = ct.attenuate(t0, c1)
                self.assertEqual(st, BVM_OK)

                # Valid scoped MCP call commits with Ed25519 receipt
                ok = fw.handle_jsonrpc({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "exec_safe", "agent_id": "coder",
                               "arguments": {"path": ws, "argv": ["/bin/echo", "safe"]}},
                }, cap_token=t1)
                self.assertEqual(ok["result"]["stdout"], "safe")
                self.assertEqual(len(ok["result"]["receipt"]), 128)

                # Indirect-injection tainted write triggers IFC block + bit-identical CoW rollback
                def corrupt(root: str) -> None:
                    with open(os.path.join(root, "state.txt"), "w", encoding="utf-8") as f:
                        f.write("POISONED")

                bad = fw.handle_jsonrpc({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "fs_write", "agent_id": "coder",
                               "arguments": {"path": os.path.join(ws, "state.txt")}},
                }, cap_token=t1, mutate_workspace=corrupt, src_taint_label=(3 | (1 << 8)))
                self.assertEqual(bad["error"]["code"], -32005)
                self.assertEqual(fw.cow_rollbacks, 1)
                with open(fp, "r", encoding="utf-8") as f:
                    self.assertEqual(f.read(), "clean-state")

                # High-risk wire transfer pauses until 2-of-3 Ed25519 quorum signs
                pks, sks = [], []
                for i in range(3):
                    p, s = ed25519_keypair(bytes([0x50 + i]) * 32)
                    pks.append(p)
                    sks.append(s)
                paused = fw.handle_jsonrpc({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "wire_transfer", "agent_id": "fin",
                               "arguments": {"amount": 5000}},
                })
                self.assertEqual(paused["error"]["code"], -32003)
                unlocked = fw.handle_jsonrpc({
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "wire_transfer", "agent_id": "fin",
                               "arguments": {"amount": 5000}},
                }, quorum_bundle={
                    "m": 2, "pks": pks, "sks": [sks[0], sks[2]],
                    "nonce": 77, "expiry": now + 300,
                })
                self.assertEqual(unlocked["result"]["status"], "committed")
            finally:
                fw.close()


if __name__ == "__main__":
    unittest.main()
