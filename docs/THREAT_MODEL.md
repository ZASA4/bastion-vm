# bastion-vm Threat Model (STRIDE, Post-Quantum & OWASP LLM Top 10)

## Assets & Trust Boundaries
- **Protected Assets**: Root KMS key (Shamir-split), post-quantum tunnel keys, proprietary source code/SQL schemas/credentials, tenant API keys & PII, LLM system prompts, enterprise audit logs, cloud/internal network endpoints, filesystem outside workspace.
- **Untrusted Inputs**: LLM prompts, RAG documents, MCP tool arguments, chunked SSE streams, HTTP headers, upstream 5xx/compromised responses, tampered policy bundles, rogue cluster gossip UDP frames, compromised binaries, disk tail corruption.

## STRIDE Mitigation Matrix
| Threat | Surface | Control | Verification |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Policy bundles, quorum, receipts, gossip, tunnel peers | Ed25519 (canonical `S < L`, torsion reject), signed UDP gossip (`BCG1`), Noise_IK mutual auth + ML-KEM-768 | RFC 8032 vectors, `test_cluster`, `test_tunnel` MITM reject |
| **Tampering** | Audit WAL, history truncation, replay, binary, bad rollout | ChaCha20-Poly1305 AEAD, RFC 6962 proofs, Startup POST binary SHA-256 attestation, canary auto-rollback | `test_wal`, `test_post` fault inject, `test_rollout` |
| **Repudiation** | Agent tool actions & startup integrity | Hash-chained Ed25519 Merkle receipts, offline regulator bundles, Ed25519-signed POST receipts | `bvm_ledger_verify_all`, `bvm_post_verify_report` |
| **Information Disclosure** | Harvest-now-decrypt-later, SSE split secrets, IP/code leaks, canary leaks | Hybrid X25519+ML-KEM-768 KEM, overlap-window SSE vault, DLP/SQL-AST/entropy classifier, HKDF tenant cache AAD | `test_pqc`, `test_sse_keepalive`, `test_dlp`, `test_cache` |
| **Denial of Service** | Infinite loops, deep JSON, flood, cluster overspend, unbounded alloc | Fuel-bounded VM, depth-32 wire parser, Keep-Alive queue backpressure (`503`), CRDT global spend, ring-buffer circuit breaker | `test_wire`, `test_cluster`, `test_zero_malloc` (0 allocs) |
| **Elevation of Privilege** | Child dept policy, 1-cent regression, SSRF, kernel escape | Deny-overrides hierarchy + SMT polytope equivalence/non-escalation prover, IPv4/IPv6 SSRF, macOS Seatbelt + `setrlimit` | `test_smt_prover`, `test_hierarchy`, `test_sandbox_kernel` |

## Residual Risks & Operational Assumptions
- On Linux without root/user namespaces, kernel containment relies on `setrlimit`, `chdir`, env-scrubbing, and systemd/Kubernetes hardening (`deploy/bastion-proxy.service`, `deploy/k8s-deployment.yaml`).
- Public internet ingress TLS termination is delegated to a service mesh/ingress in front of `bastion-proxy`; internal agent-to-proxy transport uses `bvm_tunnel.h` (Noise_IK + ML-KEM-768).
