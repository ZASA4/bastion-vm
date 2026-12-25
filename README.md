# bastion-vm (`v1.0.0`)

[![CI](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml/badge.svg)](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml)

Zero-dependency, deterministic AI execution security appliance combining a pure C++20 micro-kernel (`libbastion_vm`), a native `kqueue`/`epoll` reverse proxy (`bastion-proxy`), a standalone CLI (`bastion-vm`), pure-C11/Rust/Go/Python FFI bindings, and an interactive `/ui` control plane with an 8-scenario live attack simulator.

## Highlights
- **Hardened Micro-Cell Architecture**: Every `*.h`, `*.hpp`, `*.cpp`, `*.c`, `*.py` file under `core/` and `runtime/` is strictly `<= 259` lines.
- **Zero External Dependencies**: Pure C++20 STL + OS/Apple native APIs (`<arm_neon.h>`, `kqueue`/`epoll`, APFS `clonefile`, Seatbelt `sandbox-exec`, `setrlimit`) + Python 3.12 stdlib.
- **Cryptographic Proof & Formal Assurance**: `150,000 / 150,000` differential fuzz cases green under Release, ASan+UBSan, and TSan; `0` hot-path heap allocations verified across `Hierarchy + Temporal MTL + SSRF + Arena`.
- **10/10 OWASP LLM Top 10 (2025)**: Reproducible evidence emitted to [`benchmarks/owasp_report.json`](benchmarks/owasp_report.json).

## Live Hardware Benchmarks (`arm64`, Phase 1 → Phase 2)

| Metric | Phase 1 | Phase 2 (`latest.json`) | Notes |
| :--- | ---: | ---: | :--- |
| `ed25519_sign_us` | 54.80 µs | **16.82 µs** | Signed-window basepoint table (**3.26× faster**) |
| `ed25519_verify_us` | 104.00 µs | **58.53 µs** | Straus 4-bit windowed verify (**1.78× faster**) |
| `ed25519_batch16_per_sig_us` | — | **31.66 µs/sig** | Simultaneous multi-scalar batch verify |
| `x25519_ecdh_us` | — | **33.75 µs** | Constant-time RFC 7748 Montgomery ladder |
| `chacha20_poly1305_neon_mbs` | 384.60 MB/s | **454.00 MB/s** | ARM64 NEON 4-block parallel ChaCha20 |
| `pii_scan_simd_mbs` | — | **386.61 MB/s** | NEON 16-byte trigger pre-filter (mixed prose+secret) |
| `native_cpp_proxy_p50_us` / `p99` | — | **25.88 / 84.83 µs** | Native `kqueue`/`epoll` proxy (**7,349.68 RPS**) |
| `wire_parse_p50_us` | — | **0.292 µs** | Zero-copy OpenAI/Anthropic/Gemini/MCP parser |
| `bvm_eval_p50_us` / `hierarchy_3tier` | — | **0.042 / 0.125 µs** | Fuel-bounded VM & 3-tier deny-overrides stack |
| `kms_hkdf_derive_us` / `shamir_3of5_unseal_us` | — | **1.91 / 14.29 µs** | RFC 5869 HKDF + GF(2⁸) Shamir unseal |
| `merkle_consistency_verify_us` / `bundle` | — | **4.73 / 74.29 µs** | RFC 6962 append-only proof & regulator bundle |
| `vault_aead_redact_restore_p50_us` | — | **19.79 µs** | `stream_vault_split_leak_rate = 0.0` |
| `cow_tx_rollback_ms` | — | **0.531 ms** | APFS `clonefile` / POSIX rollback |
| `hot_eval_heap_allocs` | 0 | **0** | 10,000 iters (VM + Hierarchy + MTL + SSRF) |
| `diff_fuzz_cases_passed` | 50,000 | **150,000** | ASan + UBSan + TSan + Release |
| `owasp_llm_categories_defended` | 5 | **10 / 10** | 100% block rate across all 2025 categories |

## OWASP LLM Top 10 (2025) Defense Matrix
| Category | Defense | Rate |
| :--- | :--- | :---: |
| LLM01 Prompt Injection | IFC + De-obfuscating InjectionGuard | 100% |
| LLM02 Sensitive Info Disclosure | NEON + Overlap-Window Streaming Vault | 100% |
| LLM03 Supply Chain | Ed25519 Signed Bundles + Anti-Downgrade | 100% |
| LLM04 Data & Model Poisoning | IFC Untrusted Provenance Lattice | 100% |
| LLM05 Improper Output Handling | JSON-Schema 2020-12 + Linear Guard + SIEM Escape | 100% |
| LLM06 Excessive Agency | BastionCaps + Temporal MTL + SSRF + Seatbelt + CoW | 100% |
| LLM07 System Prompt Leakage | Canary Honeytrap Kill-Switch | 100% |
| LLM08 Vector/Embedding Weaknesses | Tenant-Isolated HKDF Cache + RAG Taint | 100% |
| LLM09 Misinformation/Auditability | Encrypted WAL + RFC 6962 Consistency Proofs | 100% |
| LLM10 Unbounded Consumption | Fuel-Bounded VM + Budget Circuit Breaker | 100% |

## Quickstart
```bash
# Build & verify all 8 gates (G1..G8)
./scripts/verify.sh

# Run standalone native C++20 reverse proxy (OpenAI/Anthropic/verify)
./build/bastion-proxy --bind 127.0.0.1 --port 8787 --upstream-host 127.0.0.1 --upstream-port 11434 --workers 4

# Run standalone CLI diagnostics
./build/bastion-vm --self-test
./build/bastion-vm --check-temporal
./build/bastion-vm --check-ssrf http://169.254.169.254/latest
./build/bastion-vm --verify-consistency 7 16
./build/bastion-vm --shamir-demo

# Start Python control plane & /ui 8-scenario live attack simulator
PYTHONPATH=runtime python3 -m bastion_vm.cli --serve --host 127.0.0.1 --port 8080
```

## Documentation & Bindings
- [Architecture Whitepaper](docs/ARCHITECTURE.md) | [API Reference](docs/API.md) | [Threat Model](docs/THREAT_MODEL.md) | [Compliance Matrix](docs/COMPLIANCE_MATRIX.md) | [Contract](CONTRACT.md)
- FFI: [C11 Umbrella Header](core/include/bastion_vm.h) | [Rust Binding](bindings/rust/bastion_vm.rs) | [Go cgo Binding](bindings/go/bastion_vm.go) | [Python SDK](runtime/bastion_vm/__init__.py)
- Deploy: [CMakeLists.txt](CMakeLists.txt) | [Dockerfile](Dockerfile) | [systemd](deploy/bastion-proxy.service) | [Kubernetes](deploy/k8s-deployment.yaml)
