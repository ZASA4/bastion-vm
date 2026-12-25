"""Hardened ThreadingHTTPServer for bastion-vm proxy & control plane."""

import http.server
import socketserver
import threading

from .proxy_core import ProxyState
from .server_handlers import handle_get, handle_post


class _ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server(host: str = "127.0.0.1", port: int = 0,
                  upstream_url: str = "", seed: bytes | None = None,
                  max_usd_default: float = 100.0) -> tuple[_ThreadingServer, ProxyState]:
    state = ProxyState(upstream_url=upstream_url, seed=seed, max_usd_default=max_usd_default)

    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            handle_get(self, state)

        def do_POST(self) -> None:  # noqa: N802
            handle_post(self, state)

    srv = _ThreadingServer((host, port), Handler)
    return srv, state


def serve_in_background(srv: _ThreadingServer) -> threading.Thread:
    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    return th
