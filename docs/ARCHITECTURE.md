# bastion-vm Architecture Whitepaper (v1.0.0)

`bastion-vm` is a zero-dependency, post-quantum, clustered sovereign AI execution security appliance combining a pure C++20 micro-kernel (`libbastion_vm`, 33 subsystems), a native `kqueue`/`epoll` HTTP/1.1 Keep-Alive + chunked SSE reverse proxy (`bastion-proxy`), a standalone native CLI (`bastion-vm`), pure-C11/Rust/Go FFI bindings, and a Python control plane & `/ui` 10-scenario live simulator.

## Layered Defense Pipeline

```
Client / Agent / MCP Caller
  -> Zero-Trust PQ Noise_IK + ML-KEM-768 Tunnel (bvm_tunnel.h, bvm_pqc.h)
  -> Power-On Self-Test (POST) KAT & Binary Attestation Gate (bvm_post.h)
  -> HTTP/1.1 Keep-Alive & Zero-Copy Wire/SSE Parser (bvm_wire.h, depth <= 32)
  -> Idempotency Replay Guard & Tenant-Isolated HKDF ChaCha20 Cache (bvm_cache.h)
  -> Multi-Tenant Budget Circuit Breaker & CRDT Global Spend Sync (bvm_budget.h, bvm_cluster.h)
  -> Past-Time LTL + Metric Temporal Logic Automaton (bvm_temporal.h)
  -> Progressive Canary Rollout Splitter & 3-Tier Deny-Overrides VM (bvm_rollout.h, bvm_hierarchy.h, bvm_vm.h)
  -> De-obfuscating Prompt-Injection & Source-Code/SQL-AST/Entropy DLP (bvm_injection.h, bvm_dlp.h)
  -> JSON-Schema Draft-2020-12 & Linear Inequality Guard (bvm_schema.h)
  -> Deterministic SSRF / Private-IP CIDR / IPv6 Firewall (bvm_ssrf.h)
  -> IFC Information-Flow Taint Lattice (bvm_ifc.h)
  -> 64B Unrolled ARM64 NEON PII Pre-Filter & Streaming Overlap-Window AEAD Vault (bvm_stream_vault.h)
  -> Native Upstream TCP / Chunked SSE Forward with Automatic Secondary Failover (bvm_net_proxy.h)
  -> Canary Honeytrap Exfiltration Kill-Switch + CRDT Cluster Revocation (bvm_canary.h, bvm_cluster.h)
  -> Vault Placeholder Restoration + Ed25519 Signed Receipt Header
  -> Encrypted Audit WAL + RFC 6962 Consistency Bundles + SIEM Exporter (bvm_wal.h, bvm_siem.h)
```

## Subsystems (33 Pure C++20 / C11 ABI Modules)
1. **Classical & Post-Quantum Crypto (`bvm_crypto.h`, `bvm_pqc.h`)**: FIPS SHA-256/512, HMAC-SHA256, 4-block/8-block ARM64 NEON `vqtbl1q_u8` ChaCha20 + 3-limb Radix-$2^{44}$ Poly1305 (`> 1.2 GB/s`), radix-$2^{51}$ RFC 8032 Ed25519 + Straus batch verify, constant-time RFC 7748 X25519, FIPS 202 SHA3-256/512 & SHAKE128/256, FIPS 203 ML-KEM-768 (`k=3, n=256, q=3329`, implicit rejection), and Hybrid X25519+ML-KEM-768 KEM.
2. **PQ Noise Tunnel (`bvm_tunnel.h`)**: 1-RTT mutual-authenticated Noise_IK + ML-KEM-768 handshake deriving directional HKDF-SHA256 ChaCha20-Poly1305 keys with 64-bit monotonic anti-replay window and automatic rekeying.
3. **Startup POST & Binary Attestation (`bvm_post.h`)**: Deterministic KATs across SHA-256, SHA3-256, ChaCha20-Poly1305, Ed25519, X25519, HKDF, Shamir GF(256), and ML-KEM-768, plus runtime SHA-256 self-binary digest (`_NSGetExecutablePath` / `/proc/self/exe`) signed with Ed25519 and fail-closed `BVM_ERR_POST_FAILED`.
4. **KMS & Shamir Vault (`bvm_kms.h`)**: RFC 5869 HKDF-SHA256, GF(2^8) Shamir `t-of-n` unsealing (`2 <= t <= n <= 16`), immediate `bvm_secure_zero()` seal, zero-downtime `kid` rotation, and Key Revocation List (KRL).
5. **Cluster Gossip & CRDT Sync (`bvm_cluster.h`)**: Zero-dependency Ed25519-signed UDP gossip (`BCG1`) syncing PN-Counter global tenant budgets and G-Set KRL / canary kill-switch session revocations across 3–16 nodes with monotonic anti-replay.
6. **Policy VM, Bundles, Prover, SMT Polytope, Hierarchy & Rollout (`bvm_vm.h`, `bvm_bundle.h`, `bvm_prover.h`, `bvm_smt_prover.h`, `bvm_hierarchy.h`, `bvm_rollout.h`)**: Fuel-bounded register VM, Ed25519-signed bundles with anti-downgrade, coordinate-compression SMT-Lite polytope equivalence/minimality/non-escalation prover over `(tool_id, role_mask, [amount_lo, amount_hi], taint_mask)`, 3-tier deny-overrides composition, and hash-bucketed progressive canary rollout (`5% -> 25% -> 100%`) with automatic atomic rollback on deny-rate or p99 spike.
7. **Temporal Logic (`bvm_temporal.h`)**: Zero-malloc `O(1)` Past-Time LTL + MTL rules (`NEVER_AFTER`, `REQUIRE_BETWEEN`, `RATE_WINDOW`) and BFS shortest counterexample finder.
8. **Firewalls & DLP (`bvm_ifc.h`, `bvm_injection.h`, `bvm_schema.h`, `bvm_ssrf.h`, `bvm_canary.h`, `bvm_anomaly.h`, `bvm_dlp.h`)**: Zero-alloc lattice taint tracking, Unicode/Base64/Hex injection normalization, Draft-2020-12 JSON-Schema + linear inequalities, canonical IPv4/IPv6 SSRF blocker, zero-alloc canary kill-switch, circular ring-buffer budget/anomaly circuit breaker, and deterministic source-code / dangerous SQL-AST / SWIFT wire / Shannon entropy (`H >= 4.5`) DLP classifier.
9. **64B NEON PII & Streaming Vault (`bvm_vault.h`, `bvm_stream_vault.h`)**: 64-byte unrolled ARM64 NEON `vmaxvq_u8` fast-skip trigger pre-filter (with 64-bit borrow-free SWAR x86_64 parity) + single-pass scanner and bounded overlap-window streaming redactor/restorer guaranteeing zero cross-chunk secret leakage.
10. **Authorization, Execution & Recovery (`bvm_caps.h`, `bvm_quorum.h`, `bvm_license.h`, `bvm_tx.h`, `bvm_sandbox.h`)**: Attenuable HMAC-chained capability tokens, M-of-N Ed25519 quorum gate, offline Ed25519 license verification, APFS `clonefile()` / POSIX SHA-256 rollback transactions, and OS kernel containment (macOS Seatbelt `sandbox-exec -p` + POSIX `setrlimit` + secret env-scrubbing).
11. **Audit, Consistency & SIEM (`bvm_ledger.h`, `bvm_wal.h`, `bvm_siem.h`)**: Selective-disclosure binary Merkle ledger, crash-safe `fsync` ChaCha20-Poly1305 WAL with torn-tail recovery, RFC 6962 append-only consistency proofs, offline regulator bundles, RFC 5424/CEF, OTLP-JSON, HMAC-SHA256 webhook signer, and Vyukov lock-free MPMC queue.
12. **Native Proxy & Wire Protocol (`bvm_wire.h`, `bvm_cache.h`, `bvm_net_proxy.h`)**: Zero-copy OpenAI/Anthropic/Gemini/MCP parser + incremental SSE parser, idempotency replay guard, HKDF per-tenant encrypted cache, and `kqueue`/`epoll` multi-worker Keep-Alive reactor pool with live chunked SSE vault redaction/restoration, canary abort, secondary failover, and native `/healthz`, `/readyz`, `/metrics`, and `/v1/verify-batch`.

## Verified Invariants
- **Strict Version Lock**: `v1.0.0` (`BVM_ABI_VERSION = 1`).
- **Micro-Cell Law**: Every source file under `core/` and `runtime/` is strictly `<= 255` lines (gate G1 `<= 300`).
- **Zero Hot-Path Allocations**: Verified `hot_eval_heap_allocs == 0` across `20,000` full Phase 3 pipeline iterations (`Hierarchy + Temporal MTL + SSRF + DLP + IFC + Canary + Budget + Anomaly` inside `bvm_arena_t`).
- **Differential Verification**: `250,000 / 250,000` fixed-seed adversarial cases green under Release, ASan+UBSan, and TSan.
