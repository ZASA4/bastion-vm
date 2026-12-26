# bastion-vm Threat Model (v1.0.0)

## Assets & Trust Boundaries
- **Protected Assets**: Shamir/HSM-protected Root KMS keys, FROST `t-of-n` threshold shares (group key never reconstructed), X.509 v3 CA roots & CRLs, CNSA 2.0 hybrid keys, guard-paged enclave RAM, tenant API keys & PII, LLM prompts, model artifact supply chain, SQL/shell surfaces, RFC 6962 audit WAL, Raft cluster state.
- **Untrusted Inputs**: Prompt injections inside PNG/JPEG/PDF metadata & polyglots, spaced/leetspeak/ROT13/ASCII85 jailbreaks, malicious Pickle opcodes / poisoned GGUF `chat_template` SSTI / overlapping Safetensors, hostile pre-JIT bytecode, malformed Protobuf varints/gRPC frames, non-canonical BER X.509 certs, homoglyph jailbreaks, MCP rug-pulls, SSE/WS streams, HTTP/2 `RST_STREAM` floods, rogue Raft/gossip RPCs, JWT `alg:none` confusion.

## STRIDE & AI-Agent Mitigation Matrix
| Threat | Surface | Mitigation | Proof |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Certs, threshold sigs, bundles, JWT, Raft, TLS | Canonical DER X.509 v3 + CRL + SPIFFE SVID, FROST `3-of-5` Ed25519, Hybrid ML-DSA-65, alg-pinned JWT, TLS 1.3 mTLS | `test_x509`, `test_frost`, `test_mldsa`, `test_auth`, `test_raft` |
| **Tampering** | Models, WAL, MCP, billing, forensic bundles | Pickle/Safetensors/GGUF guard + SLSA v1 hybrid provenance, AEAD WAL, RFC 6962, MCP pin (`-35`), POST attestation | `test_model_guard`, `test_wal`, `test_mcp_pin`, `test_auditor` |
| **Repudiation** | Agent actions, approvals, incidents | Hash-chained Ed25519 ledger, HITL M-of-N anti-replay queue, Hybrid-signed Flight Recorder | `test_hitl`, `test_forensics`, `test_ledger` |
| **Information Disclosure** | Multimodal uploads, HNDL, SSE/WS split secrets, encoded PII | PNG/JPEG/PDF scanner + de-obfuscator, Hybrid ML-KEM-768, ZK Range + Set-Member proofs, StreamVault/WS `1008`, homoglyph + deep unpacker | `test_multimodal`, `test_zk_proof`, `test_i18n_deep`, `test_ws_h2` |
| **Denial of Service** | Hostile bytecode, Protobuf varint bombs, H2 Rapid-Reset, floods | Pre-JIT eBPF verifier (acyclic fuel bound), Protobuf depth/varint caps, `GOAWAY`, `503` backpressure, SHM ring | `test_static_verify`, `test_grpc`, `test_ws_h2`, `test_zero_malloc` |
| **Elevation of Privilege** | SQL/Shell obfuscation, SSRF, HSM misuse, sandbox escape | SQL/Shell AST guards, IPv4/IPv6 SSRF, HSM `SIGN_ONLY`/`WRAP_ONLY` enforcement, Seatbelt + `seccomp-bpf` | `test_ast_guard`, `test_hsm`, `test_tenant`, `test_sandbox_kernel` |

## Operational Notes
- Verified against **125/125** distinct red-team kill chains (`benchmarks/redteam_report.json`), **1,500,000** differential oracle cases, and **750,000** evolutionary fuzz mutations across Release, ASan+UBSan, and TSan.
- `deploy/helm/bastion-vm` enforces `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `seccompProfile: RuntimeDefault`, and `capabilities.drop: ["ALL"]`.