# bastion-vm Architectural Contract (v1.0.0)

Version Lock: `v1.0.0` (`BVM_VERSION_STRING = "1.0.0"`, `BVM_ABI_VERSION = 1`). No version bumps, tags, or releases.

## Sovereign Micro-Kernel Subsystems (`core/include/bastion_vm.h`, 33 Modules)
1. **Classical Crypto (`bvm_crypto.h`)**: FIPS SHA-256/512, HMAC-SHA256, 4-block/8-block ARM64 NEON `vqtbl1q_u8` ChaCha20 + 3-limb Radix-2^44 Poly1305, RFC 8032 Ed25519 (signed-window sign, Straus verify, batch verify), RFC 7748 X25519 ECDH, `bvm_secure_zero()`.
2. **Post-Quantum Crypto (`bvm_pqc.h`)**: Pure C++20 FIPS 202 SHA3-256/512 & SHAKE128/256, FIPS 203 ML-KEM-768 (`k=3, n=256, q=3329`, constant-time implicit rejection), and Hybrid X25519+ML-KEM-768 KEM.
3. **PQ Noise Tunnel (`bvm_tunnel.h`)**: 1-RTT mutual-authenticated Noise_IK + ML-KEM-768 encrypted agent-to-proxy tunnel with HKDF-SHA256 directional keys, 64-bit anti-replay window, and automatic rekeying.
4. **Startup POST & Attestation (`bvm_post.h`)**: 8 deterministic KATs, runtime SHA-256 self-binary digest (`_NSGetExecutablePath` / `/proc/self/exe`), Ed25519-signed attestation receipt, and fail-closed `BVM_ERR_POST_FAILED`.
5. **KMS & Shamir (`bvm_kms.h`)**: RFC 5869 HKDF-SHA256, GF(2^8) Shamir `t-of-n` seal/unseal (`2 <= t <= n <= 16`), zero-downtime `kid` rotation, and Key Revocation List (KRL).
6. **Cluster Gossip & CRDT (`bvm_cluster.h`)**: Zero-dep Ed25519-signed UDP gossip (`BCG1`) syncing PN-Counter global tenant spend and G-Set KRL / canary kill-switch revocations across 3–16 nodes.
7. **Policy VM, Bundles, SMT Prover, Hierarchy & Rollout (`bvm_vm.h`, `bvm_bundle.h`, `bvm_prover.h`, `bvm_smt_prover.h`, `bvm_hierarchy.h`, `bvm_rollout.h`)**: Fuel-bounded VM, signed hot-reload with anti-downgrade, coordinate-compression SMT-Lite polytope equivalence/minimality/non-escalation prover, 3-tier deny-overrides stack, and progressive canary rollout (`5%->25%->100%`) with automatic atomic rollback.
8. **Temporal Logic (`bvm_temporal.h`)**: Zero-malloc `O(1)` Past-Time LTL + MTL automaton (`NEVER_AFTER`, `REQUIRE_BETWEEN`, `RATE_WINDOW`) + BFS counterexample finder.
9. **Firewalls & DLP (`bvm_ifc.h`, `bvm_injection.h`, `bvm_schema.h`, `bvm_ssrf.h`, `bvm_canary.h`, `bvm_anomaly.h`, `bvm_dlp.h`)**: Zero-alloc IFC taint lattice, de-obfuscating injection guard, Draft-2020-12 JSON-Schema + linear inequalities, IPv4/IPv6 SSRF blocker, zero-alloc canary kill-switch, circular ring-buffer budget/anomaly circuit breaker, and source-code / SQL-AST / SWIFT / Shannon entropy (`H >= 4.5`) DLP classifier.
10. **64B NEON PII & Streaming Vault (`bvm_vault.h`, `bvm_stream_vault.h`)**: 64-byte unrolled ARM64 NEON `vmaxvq_u8` trigger pre-filter (with 64-bit SWAR x86_64 parity) + single-pass scanner and overlap-window streaming AEAD redactor/restorer (0% chunk-split leakage).
11. **Authorization, Execution & Recovery (`bvm_caps.h`, `bvm_quorum.h`, `bvm_license.h`, `bvm_tx.h`, `bvm_sandbox.h`)**: Attenuable capability tokens, M-of-N Ed25519 quorum gate, offline license verification, APFS `clonefile()` / POSIX rollback transactions, and OS kernel containment (Seatbelt + `setrlimit` + env scrubbing).
12. **Audit, WAL & SIEM (`bvm_ledger.h`, `bvm_wal.h`, `bvm_siem.h`)**: Selective-disclosure Merkle ledger, crash-safe `fsync` encrypted WAL, RFC 6962 consistency proofs, offline regulator bundles, RFC 5424/CEF, OTLP-JSON, HMAC webhooks, and lock-free MPMC queue.
13. **Native Proxy, Wire & Cache (`bvm_wire.h`, `bvm_cache.h`, `bvm_net_proxy.h`)**: Zero-copy OpenAI/Anthropic/Gemini/MCP + SSE parser (depth `<= 32`), idempotency replay guard, HKDF per-tenant encrypted cache, and `kqueue`/`epoll` Keep-Alive + chunked SSE reactor pool with native `/healthz`, `/readyz`, `/metrics`, `/v1/verify-batch`, and secondary failover (`build/bastion-proxy`).
14. **Control Plane & FFI (`runtime/bastion_vm/`, `bindings/`)**: Zero-dep Python `ctypes` SDK (full Phase 3 parity), `/ui` 10-scenario live simulator + POST badge, compliance reports, plus pure-C11/Rust/Go FFI bindings.

## Engineering Invariants
- **Micro-Cell Law**: Every source file under `core/` and `runtime/` strictly `<= 255` lines (hard gate G1 `<= 300`).
- **Zero Forbidden Markers**: Gate G2 rejects unfinished/placeholder markers across `core/` and `runtime/`.
- **Compiler & ABI Strictness**: C++20 `-Wall -Wextra -Werror -Wshadow -Wformat=2 -Wnull-dereference -O3 -pthread` on macOS arm64 & Linux x86_64 GCC-15; pure C11 umbrella header (`-std=c11 -Wall -Wextra -Werror`).
- **Zero-Malloc & Fuzz Proof**: `hot_eval_heap_allocs == 0` (20,000 full-pipeline iters) and `250,000 / 250,000` differential fuzz cases green under Release, ASan+UBSan, and TSan.
- **8-Gate Watchdog Verification (`./scripts/verify.sh`)**: G1 Micro-Cell, G2 Markers, G3 Build + C11 + CLI + Proxy, G4 ASan+UBSan (90s), G5 TSan (90s), G6 Release + Zero-Malloc (60s), G7 Python `-W error` (60s), G8 Benchmarks JSON.
