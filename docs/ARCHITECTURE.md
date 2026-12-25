# bastion-vm Architecture Whitepaper (v1.0.0)

`bastion-vm` is a zero-dependency, deterministic AI execution security appliance combining a pure C++20 micro-kernel (`libbastion_vm`), a native `kqueue`/`epoll` HTTP/1.1 reverse proxy (`bastion-proxy`), a standalone CLI (`bastion-vm`), pure-C11/Rust/Go FFI bindings, and a Python control plane & `/ui` simulator.

## Layered Defense Pipeline

```
Client / Agent / MCP Caller
  -> Zero-Copy Wire/SSE Parser (bvm_wire.h, nesting depth <= 32)
  -> Idempotency Replay Guard & Tenant-Isolated HKDF ChaCha20 Cache (bvm_cache.h)
  -> Multi-Tenant Budget Circuit Breaker & Loop Detector (bvm_budget.h)
  -> Past-Time LTL + Metric Temporal Logic Automaton (bvm_temporal.h)
  -> 3-Tier Org -> Dept -> Agent Deny-Overrides VM (bvm_hierarchy.h, bvm_vm.h)
  -> De-obfuscating Prompt-Injection Firewall (bvm_injection.h)
  -> JSON-Schema Draft-2020-12 & Linear Inequality Guard (bvm_schema.h)
  -> Deterministic SSRF / Private-IP CIDR / IPv6 Firewall (bvm_ssrf.h)
  -> IFC Information-Flow Taint Lattice (bvm_ifc.h)
  -> ARM64 NEON PII Pre-Filter & Streaming Overlap-Window AEAD Vault (bvm_stream_vault.h)
  -> Native Upstream TCP Forward with Automatic Secondary Failover (bvm_net_proxy.h)
  -> Canary Honeytrap Exfiltration Kill-Switch (bvm_canary.h)
  -> Vault Placeholder Restoration + Ed25519 Signed Receipt Header
  -> Encrypted Audit WAL + RFC 6962 Consistency Bundles + SIEM Exporter (bvm_wal.h, bvm_siem.h)
```

## Subsystems (Pure C++20 / C11 ABI)
1. **Crypto Core (`bvm_crypto.h`)**: FIPS SHA-256/512, HMAC-SHA256, ARM64 NEON 4-block ChaCha20-Poly1305, radix-2^51 RFC 8032 Ed25519 with precomputed signed-window signing (`~18 us`), Straus verify, simultaneous batch verify (`bvm_ed25519_verify_batch`), and constant-time RFC 7748 X25519 ECDH.
2. **KMS & Shamir Vault (`bvm_kms.h`)**: RFC 5869 HKDF-SHA256, GF(2^8) Shamir `t-of-n` secret sharing (`2 <= t <= n <= 16`), immediate `bvm_secure_zero()` seal, zero-downtime `kid` rotation with grace verification, and Key Revocation List (KRL).
3. **Policy VM, Bundles, Prover & Hierarchy (`bvm_vm.h`, `bvm_bundle.h`, `bvm_prover.h`, `bvm_hierarchy.h`)**: Fuel-bounded register VM, Ed25519-signed bundles with anti-downgrade, contradiction/shadow/diff prover, and 3-tier deny-overrides monotonic tightening composition.
4. **Temporal Logic (`bvm_temporal.h`)**: Zero-malloc `O(1)` Past-Time LTL + MTL rules (`NEVER_AFTER`, `REQUIRE_BETWEEN`, `RATE_WINDOW`) and BFS shortest counterexample finder.
5. **Firewalls (`bvm_ifc.h`, `bvm_injection.h`, `bvm_schema.h`, `bvm_ssrf.h`, `bvm_canary.h`, `bvm_anomaly.h`)**: Lattice taint tracking, Unicode/Base64/Hex injection normalization, Draft-2020-12 JSON-Schema + linear/product inequalities, canonical IPv4/IPv6 SSRF blocker, honeytrap kill-switch, and Welford/EWMA anomaly guard.
6. **PII & Streaming Vault (`bvm_vault.h`, `bvm_stream_vault.h`)**: ARM64 NEON 16-byte trigger pre-filter + bounded overlap-window streaming redactor/restorer guaranteeing zero cross-chunk secret leakage.
7. **Authorization (`bvm_caps.h`, `bvm_quorum.h`, `bvm_license.h`)**: Attenuable HMAC-chained capability tokens, M-of-N Ed25519 quorum gate, and offline Ed25519 license verification.
8. **Execution & Recovery (`bvm_tx.h`, `bvm_sandbox.h`)**: macOS APFS `clonefile()` / POSIX SHA-256 rollback transactions and OS kernel containment (macOS Seatbelt `sandbox-exec -p` + POSIX `setrlimit` + secret env-scrubbing).
9. **Audit, Consistency & SIEM (`bvm_ledger.h`, `bvm_wal.h`, `bvm_siem.h`)**: Selective-disclosure binary Merkle ledger, crash-safe `fsync` ChaCha20-Poly1305 WAL with torn-tail recovery, RFC 6962 append-only consistency proofs, offline regulator bundles, RFC 5424/CEF, OTLP-JSON, HMAC-SHA256 webhook signer, and Vyukov lock-free MPMC queue.
10. **Native Proxy & Wire Protocol (`bvm_wire.h`, `bvm_cache.h`, `bvm_net_proxy.h`)**: Zero-copy OpenAI/Anthropic/Gemini/MCP parser + incremental SSE parser, idempotency replay guard, HKDF per-tenant encrypted response cache, and `kqueue`/`epoll` multi-worker reactor pool with bounded backpressure (`503`) and secondary failover.

## Invariants
- **Strict Version Lock**: `v1.0.0` (`BVM_ABI_VERSION = 1`).
- **Micro-Cell Law**: Every source file under `core/` and `runtime/` is strictly `<= 259` lines (gate G1 `<= 300`).
- **Zero Hot-Path Allocations**: Verified `hot_eval_heap_allocs == 0` across 10,000 iterations of `Hierarchy + Temporal MTL + SSRF + Arena`.
- **Differential Verification**: `150,000 / 150,000` fixed-seed adversarial cases green under Release, ASan+UBSan, and TSan.
