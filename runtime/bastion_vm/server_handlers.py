"""Route handlers for bastion-vm HTTP control plane & OpenAI proxy."""

import time
from .abi import BVM_OK, version
from .compliance_report import build_compliance_report, render_compliance_html
from .dashboard_ui import render_dashboard_html
from .metrics import render_prometheus
from .server_security import check_bearer_auth, read_json_body, send_json


def _send_text(handler, status: int, content_type: str, text: str) -> None:
    data = text.encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    handler.wfile.write(data)


def handle_get(handler, state) -> None:
    path = handler.path.split("?", 1)[0]
    if path == "/health":
        send_json(handler, 200, {
            "status": "ok", "version": version(),
            "policy_version": state.bundle.active_version(),
            "ledger_entries": state.ledger.count(),
            "signer_pk": state.pk.hex(),
        })
        return
    if path == "/metrics":
        _send_text(handler, 200, "text/plain; version=0.0.4; charset=utf-8", render_prometheus(state))
        return
    if path == "/ui":
        _send_text(handler, 200, "text/html; charset=utf-8", render_dashboard_html(state))
        return
    if path == "/v1/compliance/report":
        report = build_compliance_report(state)
        if "format=html" in handler.path:
            _send_text(handler, 200, "text/html; charset=utf-8", render_compliance_html(report))
        else:
            send_json(handler, 200, report)
        return
    send_json(handler, 404, {"error": "not_found"})


def handle_post(handler, state) -> None:
    if not check_bearer_auth(handler.headers):
        send_json(handler, 401, {"error": "unauthorized"})
        return
    path = handler.path.split("?", 1)[0]
    st, payload = read_json_body(handler)
    if st != 200 or payload is None:
        send_json(handler, st, {"error": "invalid_request"})
        return

    if path == "/v1/chat/completions":
        tenant = str(handler.headers.get("X-Bastion-Tenant", "default"))
        sess = str(handler.headers.get("X-Bastion-Session", "sess-0"))
        est = float(handler.headers.get("X-Bastion-Est-Cost", "0.01"))
        code, body, hdrs = state.evaluate_chat(payload, tenant=tenant, session_id=sess, est_cost=est)
        if "sse_body" in body:
            raw = body["sse_body"].encode("utf-8")
            handler.send_response(code)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Content-Length", str(len(raw)))
            for k, v in hdrs.items():
                handler.send_header(k, str(v))
            handler.end_headers()
            handler.wfile.write(raw)
        else:
            send_json(handler, code, body, hdrs)
        return

    if path == "/v1/verify":
        res = state.bundle.execute(
            str(payload.get("tool", "")), str(payload.get("role", "user")),
            str(payload.get("path", "/")), float(payload.get("amount", 0.0)),
            int(payload.get("taint_level", 0)),
        )
        send_json(handler, 200, res)
        return

    if path == "/v1/policy/diff":
        dp = state.prover.diff(str(payload.get("policy_a", "")), str(payload.get("policy_b", "")))
        send_json(handler, 200, dp)
        return

    if path == "/v1/policy/reload":
        dsl = str(payload.get("dsl", ""))
        ver = int(payload.get("version", 0))
        sk_hex = payload.get("sk_hex", "")
        sk = bytes.fromhex(sk_hex) if sk_hex else state.sk
        try:
            prog = state.vm.compile(dsl)
            bnd = state.bundle.sign(prog, ver, int(time.time()), str(payload.get("tenant", "default")), sk)
            rc = state.bundle.hot_reload(bnd)
            send_json(handler, 200 if rc == BVM_OK else 409,
                      {"status": rc, "active_version": state.bundle.active_version()})
        except Exception as exc:
            send_json(handler, 400, {"error": str(exc)})
        return

    if path == "/v1/quorum/approve":
        prop_desc = str(payload.get("action", ""))
        nonce = int(payload.get("nonce", 0))
        expiry = int(payload.get("expiry_epoch", int(time.time()) + 300))
        threshold = int(payload.get("threshold_m", 2))
        pks = [bytes.fromhex(h) for h in payload.get("pks", [])]
        sks = [bytes.fromhex(h) for h in payload.get("sks", [])]
        pol = state.quorum.policy(threshold, pks)
        prop = state.quorum.proposal(prop_desc, nonce, expiry)
        sigs = [state.quorum.sign(prop, s) for s in sks]
        rc, valid = state.quorum.verify(pol, prop, sigs, int(time.time()))
        if rc == BVM_OK:
            state._inc("quorum_approvals")
            state.approved_nonces.add(f"{prop_desc}:{nonce}")
        send_json(handler, 200 if rc == BVM_OK else 403, {"status": rc, "valid_signers": valid})
        return

    if path == "/v1/ledger/prove":
        idx = int(payload.get("index", 0))
        if idx < 0 or idx >= state.ledger.count():
            send_json(handler, 404, {"error": "entry_not_found"})
            return
        pf = state.ledger.prove_verdict(idx)
        send_json(handler, 200, {
            "leaf_index": pf.leaf_index,
            "depth": pf.depth,
            "leaf_hash": bytes(pf.leaf_hash).hex(),
            "siblings": [bytes(pf.siblings[i]).hex() for i in range(pf.depth)],
            "is_right": [int(pf.is_right[i]) for i in range(pf.depth)],
        })
        return

    send_json(handler, 404, {"error": "not_found"})
