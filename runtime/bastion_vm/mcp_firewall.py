"""JSON-RPC 2.0 MCP Firewall Proxy wired to Caps, IFC, Quorum, CoW & Sandbox."""

import os
import time

from .abi import BVM_ERR_TAINT_VIOLATION, BVM_OK, BVM_VERDICT_ALLOW, BVM_VERDICT_REQUIRE_APPROVAL
from .governance import CapabilityTokens, QuorumMultisig
from .ops import AuditLedger, CoWTransaction, SubprocessSandbox
from .security import AnomalyGuard, BastionVM, IFCTaintEngine, InjectionGuard


class MCPFirewall:
    def __init__(self, issuer_pk: bytes, signer_sk: bytes, workspace_root: str,
                 policy_dsl: str | None = None) -> None:
        self.issuer_pk = issuer_pk
        self.workspace_root = workspace_root
        self.vm = BastionVM()
        dsl = policy_dsl or (
            'ALLOW when tool == "fs_read" and path_under "' + workspace_root + '"\n'
            'ALLOW when tool == "fs_write" and path_under "' + workspace_root + '"\n'
            'ALLOW when tool == "exec_safe"\n'
            'REQUIRE_APPROVAL when tool == "wire_transfer" and amount > 1000\n'
            'DENY when tool == "http_exfil"\n'
        )
        self.prog = self.vm.compile(dsl)
        self.caps = CapabilityTokens()
        self.ifc = IFCTaintEngine(issuer_pk)
        self.injection = InjectionGuard()
        self.anomaly = AnomalyGuard(warmup=15)
        self.quorum = QuorumMultisig()
        self.ledger = AuditLedger(signer_sk)
        self.sandbox = SubprocessSandbox()
        self.cow_rollbacks = 0
        self.next_node = 1

    def _err(self, req_id, code: int, message: str, rec=None) -> dict:
        err: dict = {"code": code, "message": message}
        if rec is not None:
            err["data"] = {
                "receipt": bytes(rec.signature).hex(),
                "merkle_root": bytes(rec.merkle_root).hex(),
            }
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def handle_jsonrpc(self, msg: dict, cap_token=None, quorum_bundle: dict | None = None,
                       mutate_workspace=None, src_taint_label: int | None = None) -> dict:
        req_id = msg.get("id")
        if msg.get("jsonrpc") != "2.0" or msg.get("method") != "tools/call":
            return self._err(req_id, -32600, "invalid_jsonrpc_request")

        params = msg.get("params", {})
        tool = str(params.get("name", ""))
        args = params.get("arguments", {}) or {}
        agent_id = str(params.get("agent_id", "agent"))
        path = str(args.get("path", self.workspace_root))
        amount = float(args.get("amount", 0.0))
        uses_net = bool(args.get("uses_network", False))
        now = int(time.time())

        # 1. Capability delegation token verification
        if cap_token is not None:
            cst = self.caps.verify(cap_token, self.issuer_pk, agent_id, tool, path, amount, now, uses_net)
            if cst != BVM_OK:
                rec = self.ledger.append(now, 1, agent_id, tool, b"cap_denied")
                return self._err(req_id, -32001, "capability_denied", rec)

        # 2. Prompt injection check on string arguments
        arg_text = " ".join(str(v) for v in args.values())
        inj = self.injection.scan(arg_text)
        if inj["action"] == 2:
            rec = self.ledger.append(now, 1, agent_id, tool, arg_text.encode())
            return self._err(req_id, -32002, "injection_blocked", rec)

        # 3. Anomaly drift guard
        self.anomaly.observe(agent_id, 0, 1.0)

        # 4. Policy VM check
        vres = self.vm.execute(self.prog, tool, "agent", path, amount, src_taint_label or 0)
        if vres["verdict"] == BVM_VERDICT_REQUIRE_APPROVAL:
            if not quorum_bundle:
                rec = self.ledger.append(now, BVM_VERDICT_REQUIRE_APPROVAL, agent_id, tool, b"await_quorum")
                return self._err(req_id, -32003, "quorum_required", rec)
            pol = self.quorum.policy(quorum_bundle["m"], quorum_bundle["pks"])
            prop = self.quorum.proposal(f"{tool}:{amount}", quorum_bundle["nonce"], quorum_bundle["expiry"])
            sigs = [self.quorum.sign(prop, s) for s in quorum_bundle["sks"]]
            qst, _ = self.quorum.verify(pol, prop, sigs, now)
            if qst != BVM_OK:
                rec = self.ledger.append(now, 1, agent_id, tool, b"quorum_failed")
                return self._err(req_id, -32003, "quorum_failed", rec)
        elif vres["verdict"] != BVM_VERDICT_ALLOW:
            rec = self.ledger.append(now, vres["verdict"], agent_id, tool, arg_text.encode())
            return self._err(req_id, -32004, "policy_denied", rec)

        # 5. CoW transaction + IFC taint sink enforcement
        tx = CoWTransaction(self.workspace_root)
        try:
            if mutate_workspace is not None:
                mutate_workspace(self.workspace_root)
            if src_taint_label is not None:
                nid = self.next_node
                self.next_node += 2
                self.ifc.label(nid, src_taint_label, "mcp_arg")
                self.ifc.add_edge(nid, nid + 1)
                sink = 2 if uses_net or "http" in tool else 3
                if self.ifc.check_sink(nid + 1, sink, 1, False) == BVM_ERR_TAINT_VIOLATION:
                    tx.rollback()
                    self.cow_rollbacks += 1
                    rec = self.ledger.append(now, 1, agent_id, tool, b"ifc_rollback")
                    return self._err(req_id, -32005, "ifc_taint_rollback", rec)
            result_data: dict = {"tool": tool, "status": "committed"}
            if tool == "exec_safe":
                cmd = args.get("argv", ["/bin/echo", "sandboxed"])
                sres = self.sandbox.run(cmd, cwd=self.workspace_root, timeout_ms=2000)
                if sres["status"] != BVM_OK:
                    tx.rollback()
                    self.cow_rollbacks += 1
                    rec = self.ledger.append(now, 1, agent_id, tool, b"sandbox_rollback")
                    return self._err(req_id, -32006, "sandbox_failed", rec)
                result_data["stdout"] = sres["stdout"].strip()
            tx.commit()
            rec = self.ledger.append(now, BVM_VERDICT_ALLOW, agent_id, tool, arg_text.encode())
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    **result_data,
                    "receipt": bytes(rec.signature).hex(),
                    "merkle_root": bytes(rec.merkle_root).hex(),
                    "ledger_index": int(rec.entry_count - 1),
                },
            }
        finally:
            tx.close()

    def close(self) -> None:
        self.ifc.close()
        self.anomaly.close()
        self.ledger.close()
