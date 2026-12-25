"""Python CLI for bastion-vm proxy, MCP stdio firewall, and compliance reports."""

import argparse
import json
import os
import sys

from .abi import version
from .compliance_report import build_compliance_report
from .governance import ed25519_keypair
from .mcp_firewall import MCPFirewall
from .proxy_core import ProxyState
from .server import create_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bastion-vm", description="bastion-vm v1.0.0 runtime CLI")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--upstream", default="")
    parser.add_argument("--mcp-stdio", action="store_true")
    parser.add_argument("--compliance-report", action="store_true")
    args = parser.parse_args(argv)

    if args.version:
        print(f"bastion-vm v{version()}")
        return 0
    if args.self_test:
        st = ProxyState()
        code, _, _ = st.evaluate_chat({"messages": [{"role": "user", "content": "ping"}]})
        st.close()
        print(f"bastion-vm runtime self-test PASS (version={version()}, code={code})")
        return 0 if code == 200 else 1
    if args.compliance_report:
        st = ProxyState()
        rep = build_compliance_report(st)
        st.close()
        print(json.dumps(rep, indent=2))
        return 0
    if args.mcp_stdio:
        pk, sk = ed25519_keypair(os.urandom(32))
        fw = MCPFirewall(pk, sk, os.getcwd())
        try:
            for line in sys.stdin:
                line = line.strip()
                if not line:
                    continue
                msg = json.loads(line)
                resp = fw.handle_jsonrpc(msg)
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        finally:
            fw.close()
        return 0
    if args.serve:
        srv, st = create_server(host=args.host, port=args.port, upstream_url=args.upstream)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            return 0
        finally:
            srv.server_close()
            st.close()
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
