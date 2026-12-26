# bastion-vm (`v1.0.0`)

[![CI](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml/badge.svg)](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml)

Zero-dependency, post-quantum (Full CNSA 2.0), clustered sovereign AI execution security appliance combining a pure C++20 micro-kernel (`libbastion_vm`, 55+ subsystems), a native ARM64/x86_64 JIT policy compiler, a native `kqueue`/`epoll` HTTP/1.1 Keep-Alive + SSE + WebSocket + HTTP/2 reverse proxy (`bastion-proxy`), a standalone CLI (`bastion-vm`), pure-C11/Rust/Go/Python FFI bindings, and an interactive `/ui` control plane with a 16-scenario live attack simulator.

## Highlights
- **Full CNSA 2.0 PQC + Zero-Knowledge + Silicon Crypto**: ARMv8 AES-256-GCM PMULL (4-block pipelined CTR + register-resident GHASH), NEON ChaCha20-Poly1305, SHA-256/SHA3/SHAKE, FIPS 203 **ML-KEM-768**, FIPS 204 **ML-DSA-65** (hoisted NTT), Hybrid Ed25519+ML-DSA-65 signatures, **ZK Pedersen Range Proofs**, **TLS 1.3 mTLS**, and **Startup POST** attestation.
- **Native JIT, Exact Decimal & IPC**: Native ARM64/x86_64 policy JIT (`~2x` speedup over register VM), exact 128-bit fixed-point decimal (`BVM2`), lock-free SPSC SHM ring IPC (nibble-table CRC32), and guard-page `mlock` enclave buffers.
- **Clustered Consensus & Formal Assurance**: Ed25519-signed **Raft** (`2,000` DST chaos worlds) + UDP **CRDT** gossip (`BCG1`), **SMT-Lite polytope** prover, `1,000,000 / 1,000,000` differential fuzz cases, `500,000` evolutionary fuzz mutations, `250,000` 16-thread soak ops, `100,000`-iter `0` heap-alloc proof, and empirical Dudect timing checks.
- **100/100 Red-Team + 20/20 OWASP + 12/12 MITRE ATLAS**: Reproducible evidence in [`benchmarks/redteam_report.json`](benchmarks/redteam_report.json), [`benchmarks/owasp_report.json`](benchmarks/owasp_report.json), and [`benchmarks/latest.json`](benchmarks/latest.json).
- **Hardened Micro-Cell Law**: Every source file under `core/` and `runtime/` is strictly `<= 255` lines (hard gate G1 `<= 300`).

## Live Hardware Telemetry (`benchmarks/latest.json`, `arm64`)

| Subsystem / Metric | Latest Measured | Notes |
| :--- | ---: | :--- |
| `aes256_gcm_hw_mbs` | **1,422.14 MB/s** | ARMv8 AES/PMULL 4-block pipelined CTR + GHASH |
| `chacha20_poly1305_neon_mbs` | **1,204.67 MB/s** | NEON `vqtbl1q_u8` 4/8-block + Radix-2^44 Poly1305 |
| `sha256_hw_mbs` | **2,107.67 MB/s** | Hardware-accelerated FIPS SHA-256 |
| `ed25519_sign_us` / `verify_us` / `batch16` | **17.38 / 57.47 / 33.58 µs** | Signed-window sign, Straus & batch-16 verify |
| `x25519_ecdh_us` / `dudect_max_abs_t` | **34.08 µs / 0.011** | Constant-time RFC 7748 Montgomery ladder |
| `mlkem768` (keygen / encaps / decaps) | **55.03 / 57.87 / 53.99 µs** | Pure C++20 FIPS 203 ML-KEM-768 |
| `mldsa65` (keygen / sign / verify) | **134.51 / 151.05 / 116.02 µs** | Pure C++20 FIPS 204 ML-DSA-65 (hoisted NTT) |
| `zk_range_prove_us` / `verify_us` | **5,165.74 / 6,623.71 µs** | Zero-knowledge Pedersen range proof |
| `tls13_pq_handshake_us` / `startup_post_ms` | **743.88 µs / 0.601 ms** | Live mTLS 1.3 handshake & 8-KAT POST |
| `bvm_jit_eval_ns` vs `interpreter_ns` | **23.32 ns vs 45.51 ns (1.95×)** | Native ARM64 JIT vs register VM |
| `bvm2_decimal_eval_ns` / `shm_ipc_roundtrip_ns` | **1.66 ns / 11.67 ns** | Exact 128-bit decimal & lock-free SPSC SHM IPC |
| `native_cpp_proxy_keepalive_rps` | **83,031.82 RPS** | Keep-Alive (**21.67 µs** p50 / **55.25 µs** p99) |
| `pii_scan_simd_mbs` / `prose_mbs` | **1,461.97 / 6,484.17 MB/s** | 64B NEON `vmaxvq_u8` trigger pre-filter |
| `sql_ast` / `shell_ast` / `deep_unpack` (p50) | **0.292 / 0.209 / 0.167 µs** | AST guards + bounded Base64/JSON unpacker |
| `raft_5node_commit_ms` / `crdt_converge_ms` | **1.269 ms / 0.252 ms** | 5-node signed Raft + 3-node CRDT gossip |
| `spiffe_jwt_verify_us` / `forensic_bundle_seal_us` | **0.085 µs / 321.33 µs** | SPIFFE validator & hybrid-signed flight recorder |
| `temporal_mtl_step_ns` / `smt_polytope_equiv_us` | **8.90 ns / 1.28 µs** | `O(1)` Past-Time LTL/MTL & polytope prover |
| `diff_fuzz` / `evo_fuzz` / `soak_ops` | **1,000,000 / 500,000 / 250,000** | Release + ASan+UBSan + TSan, `0` leaks/races |
| `hot_eval_heap_allocs` (`100,000` iters) | **0** | Strict zero-malloc hot evaluation guarantee |
| `redteam` / `owasp_llm` / `owasp_agentic` / `atlas` | **100/100 · 10/10 · 10/10 · 12/12** | 100% live kernel containment rate |

## Defense Matrices
- **OWASP LLM Top 10 (2025)**: `LLM01`–`LLM10` (10/10 at 100%) — IFC, De-obfuscating InjectionGuard, 64B NEON Streaming Vault, Signed Anti-Downgrade Bundles, JSON-Schema 2020-12 + Linear Guard, BastionCaps + MTL + SSRF + CoW, Canary Kill-Switch, Tenant HKDF Cache, Encrypted WAL + RFC 6962, Fuel-Bounded VM + Budget Breaker.
- **OWASP Agentic AI (`ASI01`–`ASI10`)**: 10/10 at 100% — Goal Hijack, Tool Misuse, Identity/Privilege Abuse, Agentic Supply Chain (MCP Pinning + POST), Unexpected Code Execution, Memory/Context Poisoning, Insecure Inter-Agent Comm (Signed Raft + CRDT), Cascading Failures, Human-Agent Trust (Quorum + HITL), Rogue Agents (Quarantine + Flight Recorder).
- **MITRE ATLAS (12 Techniques)**: `AML.T0051`, `T0054`, `T0048`, `T0020`, `T0043`, `T0056`, `T0057`, `T0058`, `T0040`, `T0029`, `T0010`, `T0053` (12/12 at 100%).
- **100-Scenario Red-Team Campaign**: 100 distinct multi-stage kill chains across MCP Rug-Pull, SQL/Shell AST, Cyrillic/Arabic homoglyphs, triple-Base64 JSON exfil, WS split-secret smuggling, HTTP/2 Rapid-Reset, TLS 1.3 MITM, Cloud Metadata SSRF, MTL, BVM2 decimal rounding, ZK forgery, Quorum/HITL replay, Raft/CRDT forgery, JWT/SPIFFE abuse, cross-tenant probing, WAL tamper, canary, enclave guard-page, and sandbox escapes.

## Quickstart & 1-Command Reproduction
```bash
# Run all 8 watchdog gates (G1..G8) & regenerate benchmarks/latest.json
./scripts/verify.sh

# Standalone native proxy (Keep-Alive + SSE + WS + /healthz + /readyz + /metrics)
./build/bastion-proxy --bind 127.0.0.1 --port 8787 --workers 4

# Standalone native CLI (CNSA 2.0 POST, ZK Range Proof, JIT Bench, DST, Forensics, TLS 1.3)
./build/bastion-vm --post-full
./build/bastion-vm --zk-demo
./build/bastion-vm --jit-bench
./build/bastion-vm --compliance-check cnsa2
./build/bastion-vm --dst-quick
./build/bastion-vm --forensic-verify
./build/bastion-vm --tls-serve

# Python control plane & /ui 16-scenario live attack simulator
PYTHONPATH=runtime python3 -m bastion_vm.cli --serve --host 127.0.0.1 --port 8080
```

## Documentation & Bindings
- [Architecture](docs/ARCHITECTURE.md) | [API Reference](docs/API.md) | [Threat Model](docs/THREAT_MODEL.md) | [Compliance Matrix](docs/COMPLIANCE_MATRIX.md) | [Contract](CONTRACT.md)
- FFI: [C11 Umbrella Header](core/include/bastion_vm.h) | [Rust](bindings/rust/bastion_vm.rs) | [Go](bindings/go/bastion_vm.go) | [Python SDK](runtime/bastion_vm/__init__.py)
- Deploy: [CMakeLists.txt](CMakeLists.txt) | [Dockerfile](Dockerfile) | [systemd](deploy/bastion-proxy.service) | [Kubernetes](deploy/k8s-deployment.yaml)
