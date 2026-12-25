"""HTTP request hardening helpers (auth, size limits, JSON responses)."""

import hmac
import json
import os

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB hard ceiling


def check_bearer_auth(headers) -> bool:
    expected = os.environ.get("BASTION_API_KEY", "")
    if not expected:
        return True
    auth = headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return False
    return hmac.compare_digest(auth[7:].encode("utf-8"), expected.encode("utf-8"))


def read_json_body(handler) -> tuple[int, dict | None]:
    ctype = handler.headers.get("Content-Type", "")
    if "application/json" not in ctype.lower():
        return 415, None
    try:
        clen = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        return 400, None
    if clen < 0 or clen > MAX_BODY_BYTES:
        return 413, None
    raw = handler.rfile.read(clen) if clen > 0 else b"{}"
    try:
        obj = json.loads(raw.decode("utf-8"))
        return (200, obj) if isinstance(obj, dict) else (400, None)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return 400, None


def send_json(handler, status: int, body: dict, extra_headers: dict | None = None) -> None:
    data = json.dumps(body).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("X-Content-Type-Options", "nosniff")
    if extra_headers:
        for k, v in extra_headers.items():
            handler.send_header(k, str(v))
    handler.end_headers()
    handler.wfile.write(data)
