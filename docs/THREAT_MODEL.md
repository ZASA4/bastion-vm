# bastion-vm Threat Model (STRIDE & OWASP LLM Top 10)

## Assets & Trust Boundaries
- **Protected Assets**: Root KMS key (Shamir-split), tenant API keys & PII, LLM system prompts, enterprise audit logs, cloud/internal network endpoints, filesystem outside workspace.
- **Untrusted Inputs**: LLM prompts, RAG documents, MCP tool arguments, SSE streams, HTTP headers, upstream 5xx/compromised responses, tampered policy bundles, disk tail corruption.

## STRIDE Mitigation Matrix
| Threat | Surface | Control | Verification |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Policy bundles, quorum, receipts, webhooks | Ed25519 (canonical `S < L`, torsion rejection), HMAC-SHA256 | RFC 8032 vectors, tamper tests, batch16 reject |
| **Tampering** | Audit WAL, history truncation, replay | ChaCha20-Poly1305 AEAD, RFC 6962 consistency proofs, idempotency SHA-256 | `test_wal`, `test_cache`, 1-bit disk corruption |
| **Repudiation** | Agent tool actions | Hash-chained Ed25519 Merkle receipts & offline regulator bundles | `bvm_ledger_verify_all`, `bvm_wal_verify_bundle` |
| **Information Disclosure** | SSE split secrets, cross-tenant cache, canary leaks | Overlap-window streaming vault, HKDF per-tenant cache AAD, canary kill-switch | `test_stream_vault` (every byte split), `test_cache` |
| **Denial of Service** | Infinite loops, deep JSON, flood, unbounded spend | Fuel-bounded VM, depth-32 wire parser, bounded queue (`503`), budget/rate caps | `test_wire`, `test_proxy_load`, `test_zero_malloc` |
| **Elevation of Privilege** | Child dept policy, SSRF, kernel escape | Deny-overrides hierarchy + static prover, IPv4/IPv6 SSRF, macOS Seatbelt + `setrlimit` | `test_hierarchy`, `test_ssrf`, `test_sandbox_kernel` |

## Residual Risks & Operational Assumptions
- On Linux without root/user namespaces, kernel containment relies on `setrlimit`, `chdir`, env-scrubbing, and systemd/Kubernetes hardening (`deploy/bastion-proxy.service`, `deploy/k8s-deployment.yaml`).
- Upstream TLS termination is delegated to an ingress/service mesh in front of `bastion-proxy` unless running over loopback/private VPC.
