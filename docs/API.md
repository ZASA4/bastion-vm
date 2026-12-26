# bastion-vm API Reference (v1.0.0)

## Native Gateway (`bastion-proxy`, default `:8787`)
| Method & Path | Description |
| :--- | :--- |
| `GET /health`, `/healthz` | Liveness check (`{"status":"ok","version":"1.0.0"}`) |
| `GET /readyz` | Readiness + signed Startup POST attestation |
| `GET /metrics` | Prometheus text exposition (`bvm_requests_total`, `bvm_blocked_total`, `bvm_cache_hits_total`, `bvm_failovers_total`, `bvm_overloaded_503_total`) |
| `POST /v1/verify` | Zero-copy Keep-Alive fast path (`>130k RPS`): JIT VM + hierarchy, injection, SQL/Shell AST & SSRF check |
| `POST /v1/verify-batch` | Ed25519 batch receipt verification |
| `POST /v1/grpc/extproc` | Envoy `ext_proc` gRPC length-prefixed frame interceptor returning `403` immediate block or mutation |
| `POST /v1/scan/media` | Zero-dep PNG (`tEXt`/`iTXt`/`zTXt`), JPEG (`COM`/`APP1`/`APP13`), and PDF (`/OpenAction`/`/JS`) scanner |
| `POST /v1/scan/model` | Static Pickle opcode RCE analyzer (p0–5), Safetensors overlap validator & GGUF Jinja2 SSTI scanner |
| `POST /v1/chat/completions` | OpenAI-compatible JSON & chunked SSE proxy with StreamVault PII redaction/restoration & Canary kill |
| `POST /v1/messages` | Anthropic-compatible proxy with injection, SSRF & AST defense |
| `POST /v1/mcp` | MCP JSON-RPC 2.0 Rug-Pull pinning & Shell/SQL AST firewall |
| `GET /v1/realtime` | RFC 6455 WebSocket upgrade with masked frame inspection & Close `1008` abort |

Optional proxy runtime extensions (ABI-compatible C11 setters in `bvm_net_proxy.h`):
- `bvm_net_proxy_enable_tls13` / `bvm_tls13_verify_peer_x509` — RFC 8446 TLS 1.3 + X.509 v3 SPIFFE mTLS
- `bvm_net_proxy_set_auth` — enforce alg-pinned `EdDSA`/`HS256` Bearer JWT auth
- `bvm_net_proxy_pin_mcp` — register Ed25519-signed MCP tool schema pin
- `bvm_net_proxy_get_hybrid_pk` — export hybrid `Ed25519+ML-DSA-65` receipt pubkey

## Control Plane (`python3 -m bastion_vm.cli --serve`, default `:8080`)
- `GET /ui` — **20-scenario CISO Command Center** dashboard
- `POST /v1/simulate` — execute live C++20 scenarios `1..20` (returns CEF line + Ed25519 receipt)
- `GET /v1/packs`, `GET/POST /v1/hitl`, `GET /v1/metering/statement`, `POST /v1/zk/verify`
- `GET /v1/audit/bundle`, `POST /v1/audit/consistency`, `GET /v1/compliance/report[?format=html]`

## Native CLI (`build/bastion-vm`)
`--version`, `--self-test`, `--verify-x509`, `--frost-demo`, `--scan-media <path>`, `--scan-model <path>`, `--export-smt2`, `--hsm-rewrap-demo`, `--post`, `--post-full`, `--pqc-demo`, `--zk-demo`, `--jit-bench`, `--compliance-check <pci|hipaa|cnsa2|eu_ai>`, `--dst-quick`, `--forensic-verify`, `--tls-serve`, `--smt-equiv`, `--dlp-scan`, `--verify-ledger`, `--verify-license`, `--check-temporal`, `--check-ssrf`, `--verify-bundle`, `--verify-consistency`, `--shamir-demo`, `--serve-native`, `--eval-policy`, `--diff-policy`.