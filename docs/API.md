# bastion-vm API Reference (v1.0.0)

## Native Gateway (`bastion-proxy`, default `:8787`)
| Method & Path | Description |
| :--- | :--- |
| `GET /health`, `/healthz` | Liveness check (`{"status":"ok","version":"1.0.0"}`) |
| `GET /readyz` | Readiness + signed Startup POST attestation |
| `GET /metrics` | Prometheus text exposition (`bvm_requests_total`, `bvm_blocked_total`, `bvm_cache_hits_total`, `bvm_failovers_total`, `bvm_overloaded_503_total`) |
| `POST /v1/verify` | Policy (JIT VM + hierarchy), injection, SQL/Shell AST & SSRF check; supports `X-Bastion-Request-Hybrid-Sig: 1` for `X-Bastion-Hybrid-Sig` |
| `POST /v1/verify-batch` | Ed25519 batch receipt verification |
| `POST /v1/chat/completions` | OpenAI-compatible JSON & chunked SSE proxy with StreamVault PII redaction/restoration & Canary kill |
| `POST /v1/messages` | Anthropic-compatible proxy with injection, SSRF & AST defense |
| `POST /v1/mcp` | MCP JSON-RPC 2.0 Rug-Pull pinning & Shell/SQL AST firewall |
| `GET /v1/realtime` | RFC 6455 WebSocket upgrade with masked frame inspection & Close `1008` abort |

Optional proxy runtime extensions (ABI-compatible C11 setters in `bvm_net_proxy.h`):
- `bvm_net_proxy_enable_tls13` — enable RFC 8446 TLS 1.3 / mTLS transport
- `bvm_net_proxy_set_auth` — enforce alg-pinned `EdDSA`/`HS256` Bearer JWT auth
- `bvm_net_proxy_pin_mcp` — register Ed25519-signed MCP tool schema pin
- `bvm_net_proxy_get_hybrid_pk` — export hybrid `Ed25519+ML-DSA-65` receipt pubkey

## Control Plane (`python3 -m bastion_vm.cli --serve`, default `:8080`)
- `GET /ui` — 16-scenario CISO Command Center dashboard
- `POST /v1/simulate` — execute live C++20 scenarios `1..16` (returns CEF line + Ed25519 receipt)
- `GET /v1/packs` — list 4 SMT-verified compliance packs (`PCI-DSS 4.0`, `HIPAA`, `ITAR/CNSA-2.0`, `EU AI Act`)
- `GET/POST /v1/hitl` — inspect/queue HITL approval workflow actions
- `GET /v1/metering/statement` — export Ed25519-signed 128-bit fixed-point ROI statement
- `POST /v1/zk/verify` — generate & verify Zero-Knowledge Pedersen range proof (`amount <= max_limit`, value undisclosed)
- `GET /v1/audit/bundle`, `POST /v1/audit/consistency` — RFC 6962 consistency proof bundle
- `GET /v1/compliance/report[?format=html]` — SOC2/HIPAA/EU AI Act/NIST AI RMF report

## Native CLI (`build/bastion-vm`)
`--version`, `--self-test`, `--post`, `--post-full`, `--pqc-demo`, `--zk-demo`, `--jit-bench`, `--compliance-check <pci|hipaa|cnsa2|eu_ai>`, `--dst-quick`, `--forensic-verify`, `--tls-serve`, `--smt-equiv`, `--dlp-scan`, `--verify-ledger`, `--verify-license`, `--check-temporal`, `--check-ssrf`, `--verify-bundle`, `--verify-consistency`, `--shamir-demo`, `--serve-native`, `--eval-policy`, `--diff-policy`.
