# bastion-vm Threat Model (v1.0.0)

## Assets & Trust Boundaries
- **Protected Assets**: Shamir-split Root KMS key, KEK/DEK envelopes, CNSA 2.0 hybrid keys, guard-paged enclave RAM, tenant API keys & PII, LLM system prompts, SQL/shell execution surfaces, RFC 6962 audit WAL, Raft cluster policy state.
- **Untrusted Inputs**: LLM prompts, homoglyph/multi-language jailbreaks, multi-layer Base64/JSON/URL payloads, MCP tool schemas & mid-session mutations, chunked SSE/WebSocket streams, HTTP/2 `RST_STREAM` floods, rogue Raft/gossip RPCs, JWT `alg:none` confusion, malicious binaries.

## STRIDE & AI-Agent Mitigation Matrix
| Threat | Surface | Mitigation | Proof |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Bundles, quorum, HITL, JWT, Raft, TLS | Ed25519 + Hybrid ML-DSA-65, alg-pinned JWT/SPIFFE, Ed25519-signed Raft RPCs, TLS 1.3 mTLS | `test_mldsa`, `test_auth`, `test_raft`, `test_tls13` |
| **Tampering** | Audit WAL, MCP schemas, billing, forensic bundles | AES-256-GCM / ChaCha20-Poly1305 AEAD, RFC 6962 proofs, MCP Rug-Pull pin (`-35`), Continuous Auditor, POST attestation | `test_wal`, `test_mcp_pin`, `test_metering`, `test_auditor` |
| **Repudiation** | Agent actions, approvals, incidents | Hash-chained Ed25519 ledger, HITL M-of-N anti-replay queue, Hybrid-signed Flight Recorder | `test_hitl`, `test_forensics`, `test_ledger` |
| **Information Disclosure** | Harvest-now-decrypt-later, SSE/WS split secrets, encoded PII | Hybrid X25519+ML-KEM-768, ZK Pedersen range proofs, StreamVault/WS `1008`, UTS #39 homoglyph + recursive unpacker | `test_zk_proof`, `test_i18n_deep`, `test_ws_h2`, `test_dropin_protocols` |
| **Denial of Service** | HTTP/2 Rapid-Reset, depth-50 bombs, infinite loops, queue flood | `GOAWAY(ENHANCE_YOUR_CALM)`, bounded unpacker (`depth=8, 256KB`), fuel-bounded JIT VM, `503` backpressure, SHM ring | `test_ws_h2`, `test_i18n_deep`, `test_shm_ipc`, `test_zero_malloc` |
| **Elevation of Privilege** | SQL/Shell obfuscation, SSRF, cross-tenant probe, sandbox escape | Recursive-descent SQL & Shell AST guards, IPv4/IPv6 SSRF, 64-tenant HKDF isolation, macOS Seatbelt + Linux `seccomp-bpf` | `test_ast_guard`, `test_tenant`, `test_sandbox_kernel` |

## Operational Notes
- Linux syscall containment uses `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` blocking `socket/connect/bind/listen/ptrace/mount`; macOS uses Seatbelt (`sandbox-exec`).
- `deploy/helm/bastion-vm` enforces `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `seccompProfile: RuntimeDefault`, and `capabilities.drop: ["ALL"]`.
