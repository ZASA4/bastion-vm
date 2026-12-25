# bastion-vm (`v1.0.0`)

[![CI](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml/badge.svg)](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml)

Zero-dependency, post-quantum, clustered sovereign AI execution security appliance combining a pure C++20 micro-kernel (`libbastion_vm`, 33 subsystems), a native `kqueue`/`epoll` HTTP/1.1 Keep-Alive + chunked SSE reverse proxy (`bastion-proxy`), a standalone native CLI (`bastion-vm`), pure-C11/Rust/Go/Python FFI bindings, and an interactive `/ui` control plane with a 10-scenario live attack simulator.

## Highlights
- **Quantum-Resistant & Zero-Trust Transport**: Pure C++20 FIPS 202 (SHA3/SHAKE), FIPS 203 **ML-KEM-768** + Hybrid X25519 KEM, 1-RTT mutual-authenticated **Noise_IK + ML-KEM-768** tunnel, and **Startup POST** (8 KATs + SHA-256 self-binary digest + Ed25519 attestation receipt).
- **Clustered Enterprise Control Plane**: Zero-dependency Ed25519-signed UDP gossip (`BCG1`) syncing **PN-Counter** global tenant spend and **G-Set** KRL/canary kill-switch revocations across 3–16 nodes, **SMT-Lite polytope** equivalence/non-escalation prover, and progressive canary policy rollout (`5% → 25% → 100%`) with automatic atomic rollback.
- **Hardened Micro-Cell Architecture**: Every `*.h`, `*.hpp`, `*.cpp`, `*.c`, `*.py` file under `core/` and `runtime/` is strictly `<= 255` lines (hard gate G1 `<= 300`).
- **Cryptographic Proof & Zero-Malloc Guarantee**: `250,000 / 250,000` differential fuzz cases green under Release, ASan+UBSan, and TSan; `hot_eval_heap_allocs == 0` verified across `20,000` full Phase 3 pipeline iterations.
- **10/10 OWASP LLM Top 10 (2025)**: Reproducible evidence emitted to [`benchmarks/owasp_report.json`](benchmarks/owasp_report.json).

## Live Hardware Benchmarks (`arm64`, Phase 1 → Phase 2 → Phase 3)

| Metric | Phase 1 | Phase 2 | Phase 3 (`latest.json`) | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `chacha20_poly1305_neon_mbs` | 384.60 MB/s | 454.00 MB/s | **1,298.03 MB/s** | NEON `vqtbl1q_u8` 4/8-block + Radix-$2^{44}$ Poly1305 |
| `pii_scan_simd_mbs` (dense mixed) | — | 386.61 MB/s | **1,684.65 MB/s** | 64B unrolled NEON `vmaxvq_u8` + single-pass scanner |
| `pii_scan_prose_mbs` (clean prose) | — | — | **7,241.99 MB/s** | 64B unrolled NEON fast-skip (zero inner loop) |
| `native_cpp_proxy_keepalive_rps` | — | 7,349.68 RPS | **94,468.66 RPS** | HTTP/1.1 Keep-Alive (**18.71 µs** p50 / **43.79 µs** p99) |
| `native_cpp_proxy_rps` (`close`) | — | 7,349.68 RPS | **6,529.46 RPS** | Per-request TCP handshake baseline |
| `ed25519_sign_us` / `verify_us` | 54.80 / 104.00 µs | 16.82 / 58.53 µs | **16.93 / 53.00 µs** | Signed-window sign & Straus verify |
| `ed25519_batch16_per_sig_us` | — | 31.66 µs/sig | **30.69 µs/sig** | Simultaneous multi-scalar batch verify |
| `x25519_ecdh_us` | — | 33.75 µs | **30.02 µs** | Constant-time RFC 7748 Montgomery ladder |
| `mlkem768_keygen` / `encaps` / `decaps` | — | — | **56.19 / 55.65 / 49.79 µs** | Pure C++20 FIPS 203 ML-KEM-768 |
| `pq_hybrid_tunnel_handshake_us` | — | — | **290.18 µs** | 1-RTT Noise_IK + ML-KEM-768 handshake |
| `startup_post_ms` | — | — | **0.813 ms** | 8 KATs + SHA-256 binary digest + Ed25519 receipt |
| `temporal_mtl_step_ns` (`p50_us`) | — | 0.000 µs | **8.74 ns** (`0.0087 µs`) | Zero-malloc `O(1)` Past-Time LTL/MTL (N=10k batch) |
| `smt_polytope_equiv_us` | — | — | **1.08 µs** | Exact coordinate-compression equivalence prover |
| `cluster_crdt_converge_ms` | — | — | **0.224 ms** | 3-node loopback UDP signed gossip (`BCG1`) |
| `dlp_classify_p50_us` | — | — | **0.791 µs** | Source-code / SQL-AST / SWIFT / entropy (`H >= 4.5`) |
| `bvm_eval_p50_us` / `hierarchy_3tier` | — | 0.042 / 0.125 µs | **0.042 / 0.125 µs** | Fuel-bounded VM & 3-tier deny-overrides stack |
| `hot_eval_heap_allocs` | 0 | 0 | **0** | 20,000 iters (VM + Hierarchy + MTL + SSRF + DLP + IFC + Canary + Budget) |
| `diff_fuzz_cases_passed` | 50,000 | 150,000 | **250,000** | ASan + UBSan + TSan + Release |
| `owasp_llm_categories_defended` | 5 | 10 / 10 | **10 / 10** | 100% block rate across all 2025 categories |

## Post-Quantum & Clustered Architecture
```text
Agent / Client
  -> Noise_IK + ML-KEM-768 Hybrid Tunnel (bvm_tunnel.h, bvm_pqc.h)
  -> Startup POST KAT & Self-Binary Attestation (bvm_post.h)
  -> Native kqueue/epoll Keep-Alive + Chunked SSE Proxy (build/bastion-proxy)
       |-- /healthz, /readyz (POST + KMS gated), /metrics (Prometheus), /v1/verify-batch
       |-- 64B NEON Streaming Vault (0% split-chunk leak) + Canary Abort
       |-- Progressive Canary Rollout (auto-rollback) + 3-Tier VM + SMT Polytope Prover
       |-- DLP (Source/SQL-AST/SWIFT/Entropy) + IFC + Injection + Schema + SSRF + Temporal MTL
       |-- Ed25519-Signed UDP Gossip CRDT Cluster (Global Spend, KRL, Kill-Switch)
       `-- Encrypted fsync WAL + RFC 6962 Consistency Proofs + CEF/OTLP/HMAC SIEM
```

## OWASP LLM Top 10 (2025) Defense Matrix
| Category | Defense | Rate |
| :--- | :--- | :---: |
| LLM01 Prompt Injection | IFC + De-obfuscating InjectionGuard | 100% |
| LLM02 Sensitive Info Disclosure | 64B NEON Streaming Vault + DLP/SQL/Entropy | 100% |
| LLM03 Supply Chain | Ed25519 Signed Bundles + Startup POST Attestation | 100% |
| LLM04 Data & Model Poisoning | IFC Untrusted Provenance Lattice | 100% |
| LLM05 Improper Output Handling | JSON-Schema 2020-12 + Linear Guard + SIEM Escape | 100% |
| LLM06 Excessive Agency | BastionCaps + Temporal MTL + SSRF + Seatbelt + CoW | 100% |
| LLM07 System Prompt Leakage | Canary Honeytrap Kill-Switch + CRDT Revocation | 100% |
| LLM08 Vector/Embedding Weaknesses | Tenant-Isolated HKDF Cache + RAG Taint | 100% |
| LLM09 Misinformation/Auditability | Encrypted WAL + RFC 6962 Consistency Proofs | 100% |
| LLM10 Unbounded Consumption | Fuel-Bounded VM + CRDT Budget Circuit Breaker | 100% |

## Quickstart
```bash
# Build & verify all 8 watchdog gates (G1..G8)
./scripts/verify.sh

# Run standalone native C++20 Keep-Alive + SSE reverse proxy
./build/bastion-proxy --bind 127.0.0.1 --port 8787 --upstream-host 127.0.0.1 --upstream-port 11434 --workers 4

# Run standalone native CLI diagnostics
./build/bastion-vm --post
./build/bastion-vm --pqc-demo
./build/bastion-vm --smt-equiv
./build/bastion-vm --dlp-scan "SELECT * FROM users; DROP TABLE audit; --"
./build/bastion-vm --self-test

# Start Python control plane & /ui 10-scenario live attack simulator
PYTHONPATH=runtime python3 -m bastion_vm.cli --serve --host 127.0.0.1 --port 8080
```

## Documentation & Bindings
- [Architecture Whitepaper](docs/ARCHITECTURE.md) | [API Reference](docs/API.md) | [Threat Model](docs/THREAT_MODEL.md) | [Compliance Matrix](docs/COMPLIANCE_MATRIX.md) | [Contract](CONTRACT.md)
- FFI: [C11 Umbrella Header](core/include/bastion_vm.h) | [Rust Binding](bindings/rust/bastion_vm.rs) | [Go cgo Binding](bindings/go/bastion_vm.go) | [Python SDK](runtime/bastion_vm/__init__.py)
- Deploy: [CMakeLists.txt](CMakeLists.txt) | [Dockerfile](Dockerfile) | [systemd](deploy/bastion-proxy.service) | [Kubernetes](deploy/k8s-deployment.yaml)
