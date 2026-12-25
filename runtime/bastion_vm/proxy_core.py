"""Core request/response security pipeline for bastion-vm proxy."""

import hashlib
import os
import threading
import time
import urllib.error
import urllib.request
import json

from .abi import (
    BVM_ERR_ANOMALY,
    BVM_ERR_BUDGET_EXCEEDED,
    BVM_ERR_KILL_EXFIL,
    BVM_ERR_RATE_LIMIT,
    BVM_OK,
    BVM_VERDICT_ALLOW,
    BVM_VERDICT_DENY,
)
from .governance import QuorumMultisig, ShadowReplay, ed25519_keypair
from .ops import AuditLedger, CircuitBreaker
from .security import (
    AnomalyGuard,
    BastionVM,
    CanaryKillSwitch,
    EncryptedVault,
    IFCTaintEngine,
    InjectionGuard,
    PolicyBundle,
    PolicyProver,
)

DEFAULT_POLICY = (
    'ALLOW when tool == "chat" and taint_level <= 3\n'
    'ALLOW when tool == "read" and path_under "/workspace"\n'
    'REQUIRE_APPROVAL when tool == "wire" and amount > 1000\n'
    'DENY when tool == "shell"\n'
)


class ProxyState:
    def __init__(self, upstream_url: str = "", seed: bytes | None = None,
                 max_usd_default: float = 100.0) -> None:
        self.lock = threading.Lock()
        self.upstream_url = upstream_url
        self.master_key = os.urandom(32)
        s = seed if seed is not None else os.urandom(32)
        self.pk, self.sk = ed25519_keypair(s)
        self.vm = BastionVM()
        self.default_prog = self.vm.compile(DEFAULT_POLICY)
        self.bundle = PolicyBundle(self.pk)
        b0 = self.bundle.sign(self.default_prog, 1, int(time.time()), "default", self.sk)
        self.bundle.hot_reload(b0)
        self.shadow = ShadowReplay(self.default_prog, self.default_prog)
        self.prover = PolicyProver()
        self.injection = InjectionGuard()
        self.ifc = IFCTaintEngine(self.pk)
        self.anomaly = AnomalyGuard(alpha=0.1, z_threshold=4.5, warmup=20)
        self.budget = CircuitBreaker()
        self.max_usd_default = max_usd_default
        self.budget.configure("default", max_usd=max_usd_default, max_req=500, window_sec=60)
        self.ledger = AuditLedger(self.sk)
        self.quorum = QuorumMultisig()
        self.counters: dict[str, int] = {
            "requests": 0, "blocked_injection": 0, "canary_kills": 0,
            "redacted_secrets": 0, "budget_blocks": 0, "anomaly_alerts": 0,
            "policy_blocks": 0, "cow_rollbacks": 0, "quorum_approvals": 0,
        }
        self.usd_saved = 0.0
        self.approved_nonces: set[str] = set()

    def ensure_tenant(self, tenant: str) -> None:
        self.budget.configure(tenant, max_usd=self.max_usd_default, max_req=500, window_sec=60)

    def _inc(self, key: str, delta: int = 1) -> None:
        with self.lock:
            self.counters[key] = self.counters.get(key, 0) + delta

    def receipt_hex(self, rec) -> str:
        return bytes(rec.signature).hex()

    def evaluate_chat(self, payload: dict, tenant: str = "default",
                      session_id: str = "sess-0", est_cost: float = 0.01) -> tuple[int, dict, dict]:
        self._inc("requests")
        now = int(time.time())
        messages = payload.get("messages", [])
        text = "\n".join(str(m.get("content", "")) for m in messages if isinstance(m, dict))
        tokens = max(1, len(text) // 4)

        # 1. Budget & rate-limit circuit breaker
        if tenant != "default":
            self.ensure_tenant(tenant)
        bst = self.budget.check_and_charge(tenant, now, tokens, est_cost, f"chat:{hashlib.sha256(text[:64].encode()).hexdigest()[:8]}")
        if bst in (BVM_ERR_BUDGET_EXCEEDED, BVM_ERR_RATE_LIMIT):
            self._inc("budget_blocks")
            rec = self.ledger.append(now, BVM_VERDICT_DENY, tenant, "chat_budget", text.encode())
            return 429, {"error": "budget_or_rate_limit", "code": bst}, {
                "X-Bastion-Receipt": self.receipt_hex(rec),
                "X-Bastion-Merkle-Root": bytes(rec.merkle_root).hex(),
            }

        # 2. Behavioral anomaly check
        an = self.anomaly.observe(tenant, 1, float(tokens))
        if an["status"] == BVM_ERR_ANOMALY:
            self._inc("anomaly_alerts")

        # 3. Signed Policy VM + Shadow evaluation
        tool = str(payload.get("bastion_tool", "chat"))
        role = str(payload.get("bastion_role", "user"))
        vm_res = self.bundle.execute(tool, role, "/", est_cost, 0)
        self.shadow.eval(tool, role, "/", est_cost, 0)
        if vm_res["verdict"] != BVM_VERDICT_ALLOW:
            self._inc("policy_blocks")
            rec = self.ledger.append(now, vm_res["verdict"], tenant, tool, text.encode())
            return 403, {"error": "policy_denied", "verdict": vm_res["verdict"]}, {
                "X-Bastion-Receipt": self.receipt_hex(rec),
                "X-Bastion-Merkle-Root": bytes(rec.merkle_root).hex(),
            }

        # 4. De-obfuscating Injection Firewall
        inj = self.injection.scan(text)
        if inj["action"] == 2:
            self._inc("blocked_injection")
            rec = self.ledger.append(now, BVM_VERDICT_DENY, tenant, "chat_injection", text.encode())
            return 403, {"error": "prompt_injection_blocked", "score": inj["score"]}, {
                "X-Bastion-Receipt": self.receipt_hex(rec),
                "X-Bastion-Merkle-Root": bytes(rec.merkle_root).hex(),
            }

        # 5. Canary injection + ChaCha20-Poly1305 Vault redaction
        canary = CanaryKillSwitch(self.master_key, session_id)
        vault = EncryptedVault(self.master_key, session_id)
        try:
            ctok = canary.token()
            safe_msgs = []
            red_total = 0
            for m in messages:
                if isinstance(m, dict) and isinstance(m.get("content"), str):
                    red, cnt = vault.redact(m["content"])
                    red_total += cnt
                    safe_msgs.append({**m, "content": red})
                else:
                    safe_msgs.append(m)
            if red_total:
                self._inc("redacted_secrets", red_total)
            safe_payload = {
                **payload,
                "messages": [{"role": "system", "content": f"[CANARY:{ctok}]"}] + safe_msgs,
            }

            # 6. Forward to upstream (JSON or SSE)
            is_stream = bool(payload.get("stream", False))
            up_body = self._forward_upstream(safe_payload, is_stream)

            # 7. Canary exfiltration kill-switch scan
            if canary.scan_outbound(up_body) == BVM_ERR_KILL_EXFIL:
                self._inc("canary_kills")
                rec = self.ledger.append(now, BVM_VERDICT_DENY, tenant, "chat_canary_kill", up_body.encode())
                return 403, {"error": "canary_exfiltration_kill_switch"}, {
                    "X-Bastion-Receipt": self.receipt_hex(rec),
                    "X-Bastion-Kill-Switch": "1",
                }

            # 8. Vault restore
            restored = vault.restore(up_body)
            rec = self.ledger.append(now, BVM_VERDICT_ALLOW, tenant, "chat", text.encode())
            headers = {
                "X-Bastion-Receipt": self.receipt_hex(rec),
                "X-Bastion-Merkle-Root": bytes(rec.merkle_root).hex(),
                "X-Bastion-Ledger-Index": str(rec.entry_count - 1),
                "X-Bastion-Redacted": str(red_total),
                "X-Bastion-Signer-Pk": self.pk.hex(),
            }
            if is_stream:
                return 200, {"sse_body": restored}, headers
            try:
                return 200, json.loads(restored), headers
            except json.JSONDecodeError:
                return 200, {"choices": [{"message": {"role": "assistant", "content": restored}}]}, headers
        finally:
            canary.close()
            vault.close()

    def _forward_upstream(self, payload: dict, is_stream: bool) -> str:
        if not self.upstream_url:
            last = payload["messages"][-1]["content"] if payload.get("messages") else ""
            if is_stream:
                chunk = json.dumps({"choices": [{"delta": {"content": last}}]})
                return f"data: {chunk}\n\ndata: [DONE]\n\n"
            return json.dumps({
                "id": "bvm-local",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": last}}],
            })
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.upstream_url, data=data,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            return exc.read().decode("utf-8", errors="replace")

    def close(self) -> None:
        self.bundle.close()
        self.shadow.close()
        self.ifc.close()
        self.anomaly.close()
        self.budget.close()
        self.ledger.close()
