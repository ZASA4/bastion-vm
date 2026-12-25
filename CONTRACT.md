# bastion-vm Architectural Contract (v1.0.0)

Version Lock: `v1.0.0` (`BVM_VERSION_STRING = "1.0.0"`, `BVM_ABI_VERSION = 1`). No version bumps, tags, or releases.

## Core & Enterprise Subsystems (`core/include/bastion_vm.h`)
1. **Crypto Core (`bvm_crypto.h`)**: FIPS SHA-256/512, HMAC-SHA256, ARM64 NEON 4-block ChaCha20-Poly1305 AEAD, RFC 8032 Ed25519 (signed-window sign, Straus verify, batch verify), RFC 7748 X25519 ECDH, `bvm_secure_zero()`.
2. **KMS & Shamir (`bvm_kms.h`)**: RFC 5869 HKDF-SHA256, GF(2^8) Shamir `t-of-n` seal/unseal (`2 <= t <= n <= 16`), zero-downtime `kid` rotation, and Key Revocation List (KRL).
3. **Policy VM, Bundles & Prover (`bvm_vm.h`, `bvm_bundle.h`, `bvm_prover.h`)**: Fuel-bounded register VM, Ed25519-signed hot-reload with anti-downgrade, contradiction/shadow/diff prover with counterexamples.
4. **Hierarchy & Temporal Logic (`bvm_hierarchy.h`, `bvm_temporal.h`)**: 3-tier Org -> Dept -> Agent deny-overrides composition with static monotonic proof; zero-malloc Past-Time LTL + MTL automaton (`NEVER_AFTER`, `REQUIRE_BETWEEN`, `RATE_WINDOW`) + BFS counterexample finder.
5. **Firewalls (`bvm_ifc.h`, `bvm_injection.h`, `bvm_schema.h`, `bvm_ssrf.h`, `bvm_canary.h`, `bvm_anomaly.h`)**: IFC taint lattice, de-obfuscating injection guard, Draft-2020-12 JSON-Schema + linear/product inequality firewall, zero-malloc IPv4/IPv6 SSRF blocker, canary kill-switch, and Welford/EWMA anomaly guard.
6. **PII & Streaming Vault (`bvm_vault.h`, `bvm_stream_vault.h`)**: ARM64 NEON 16-byte PII trigger pre-filter + overlap-window streaming AEAD redactor/restorer (0% chunk-split leakage).
7. **Authorization (`bvm_caps.h`, `bvm_quorum.h`, `bvm_license.h`)**: Attenuable capability tokens, M-of-N Ed25519 quorum gate, and offline Ed25519 license verification.
8. **Execution & Recovery (`bvm_tx.h`, `bvm_sandbox.h`)**: macOS APFS `clonefile()` / POSIX rollback transactions and OS kernel containment (macOS Seatbelt `sandbox-exec -p` + POSIX `setrlimit` + env scrubbing).
9. **Audit, WAL & SIEM (`bvm_ledger.h`, `bvm_wal.h`, `bvm_siem.h`)**: Selective-disclosure Merkle ledger, crash-safe `fsync` encrypted WAL, RFC 6962 consistency proofs, offline regulator bundles, RFC 5424/CEF, OTLP-JSON, HMAC webhooks, and lock-free MPMC queue.
10. **Native Proxy, Wire & Cache (`bvm_wire.h`, `bvm_cache.h`, `bvm_net_proxy.h`)**: Zero-copy OpenAI/Anthropic/Gemini/MCP + SSE parser (depth `<= 32`), idempotency replay guard, HKDF per-tenant encrypted response cache, and `kqueue`/`epoll` multi-worker reactor pool with secondary failover (`build/bastion-proxy`).
11. **Control Plane & FFI (`runtime/bastion_vm/`, `bindings/`)**: Zero-dep Python `ctypes` SDK, `/ui` 8-scenario live attack simulator, `/metrics`, compliance reports, plus Rust/Go/C11 FFI bindings.

## Engineering Invariants
- **Micro-Cell Law**: Every source file under `core/` and `runtime/` strictly `<= 259` lines (hard gate G1 `<= 300`).
- **Zero Forbidden Markers**: Gate G2 rejects unfinished/placeholder markers across `core/` and `runtime/`.
- **Compiler & ABI Strictness**: C++20 `-Wall -Wextra -Werror -Wshadow -Wformat=2 -Wnull-dereference -O3 -pthread` on macOS arm64 & Linux x86_64; pure C11 umbrella header (`-std=c11 -Wall -Wextra -Werror`).
- **Zero-Malloc & Fuzz Proof**: `hot_eval_heap_allocs == 0` (10,000 iters) and `150,000 / 150,000` differential fuzz cases green under Release, ASan+UBSan, and TSan.
- **8-Gate Verification (`./scripts/verify.sh`)**: G1 Micro-Cell, G2 Markers, G3 Build + C11 + CLI + Proxy, G4 ASan+UBSan, G5 TSan, G6 Release + Zero-Malloc, G7 Python (`-W error`), G8 Benchmarks JSON.
