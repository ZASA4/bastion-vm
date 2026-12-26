# bastion-vm (`v1.0.0`)

[![CI](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml/badge.svg)](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml)

Zero-dependency, post-quantum (Full CNSA 2.0), clustered sovereign AI execution security appliance combining a pure C++20 micro-kernel (`libbastion_vm`, **63 subsystems**), an eBPF-grade static pre-JIT verifier + native ARM64/x86_64 JIT, a zero-copy `kqueue`/`epoll` HTTP/1.1 Keep-Alive + gRPC `ext_proc` + SSE + WebSocket reverse proxy (`bastion-proxy`, **131k+ RPS**), a standalone CLI (`bastion-vm`), pure-C11/C++20/Rust/Go/TS/Python SDKs, and an interactive `/ui` control plane with a **20-scenario** live CISO Command Center.

## Highlights
- **Enterprise PKI, FROST Threshold & HSM**: Strict canonical ASN.1 DER **X.509 v3** parser, 3-tier CA chain validator, signed CRL & **SPIFFE SVID** extractor; Feldman VSS DKG + **FROST `3-of-5` threshold Ed25519** signing (zero single-point private key); PKCS#11-aligned **HSM provider vtable** with online DEK re-wrapping.
- **Full CNSA 2.0 PQC + Zero-Knowledge + Silicon Crypto**: 8-block Karatsuba PMULL **AES-256-GCM (`6.34 GB/s`)**, NEON ChaCha20-Poly1305, SHA-256/SHA3/SHAKE, FIPS 203 **ML-KEM-768**, FIPS 204 **ML-DSA-65**, Hybrid Ed25519+ML-DSA-65, Straus MSM **ZK Pedersen Range Proofs (`2.12 ms` verify)** & **1-of-K ZK Set-Membership**, **TLS 1.3 mTLS**, and **Startup POST**.
- **Multimodal, Supply-Chain & gRPC Mesh Defense**: Zero-dep **PNG/JPEG/PDF** injection & polyglot scanner with spaced/leetspeak/ROT13/ASCII85 de-obfuscation; **Pickle opcode RCE** (p0–5), **Safetensors** overlap, **GGUF Jinja2 SSTI** & **SLSA v1** hybrid provenance verifier; zero-dep **Protobuf/HPACK/gRPC Envoy `ext_proc`** interceptor.
- **Formal Pre-JIT Safety & Consensus**: Mandatory **eBPF-grade abstract-interpretation bytecode verifier** + **SMT-LIB2 `QF_LIRA`** exporter, native JIT (`2.25×` speedup), exact 128-bit decimal (`BVM2`), Ed25519-signed **Raft** (`2,000` DST chaos worlds) + UDP **CRDT** gossip (`BCG1`).
- **Gold-Master Verification**: **`1,500,000`** differential oracle cases, **`750,000`** evolutionary fuzz mutations, **`250,000`** 16-thread soak ops, **`150,000`**-iter **`0` heap-alloc** proof, **`125/125`** APT red-team campaigns, **`20/20`** OWASP (`10` LLM + `10` Agentic), and **`12/12`** MITRE ATLAS.
- **Hardened Micro-Cell Law**: Every source file under `core/` and `runtime/` is strictly `<= 255` lines (hard gate G1 `<= 300`).

## Live Hardware Telemetry (`benchmarks/latest.json`, `arm64`)

| Subsystem / Metric | Latest Measured | Notes |
| :--- | ---: | :--- |
| `aes256_gcm_hw_mbs` | **6,341.66 MB/s** | 8-block pipelined CTR + Karatsuba PMULL GHASH |
| `chacha20_poly1305_neon_mbs` | **1,004.04 MB/s** | NEON `vqtbl1q_u8` 4/8-block + Radix-2^44 Poly1305 |
| `sha256_hw_mbs` | **2,215.40 MB/s** | Hardware-accelerated FIPS SHA-256 |
| `ed25519_sign_us` / `verify_us` / `batch16` | **20.40 / 63.51 / 38.20 µs** | Signed-window sign, Straus & batch-16 verify |
| `x25519_ecdh_us` / `dudect_max_abs_t` | **39.37 µs / 0.303** | Constant-time RFC 7748 Montgomery ladder |
| `mlkem768` (keygen / encaps / decaps) | **57.86 / 63.75 / 57.96 µs** | Pure C++20 FIPS 203 ML-KEM-768 |
| `mldsa65` (keygen / sign / verify) | **132.06 / 150.88 / 116.58 µs** | Pure C++20 FIPS 204 ML-DSA-65 (hoisted NTT) |
| `x509_chain_verify_us` / `frost_3of5_sign_us` | **210.40 µs / 3,604.78 µs** | 3-tier DER CA+CRL+SVID & FROST `3-of-5` Ed25519 |
| `zk_range_prove_us` / `verify_us` / `set_member` | **4,808.99 / 2,121.40 / 178.62 µs** | Straus MSM range proof & CDS 1-of-4 OR-proof |
| `tls13_pq_handshake_us` / `startup_post_ms` | **664.83 µs / 0.618 ms** | Live mTLS 1.3 handshake & 8-KAT POST |
| `bvm_jit_eval_ns` vs `interpreter_ns` | **20.06 ns vs 45.16 ns (2.25×)** | Native ARM64 JIT vs register VM |
| `ebpf_verify_us` / `bvm2_decimal_eval_ns` | **0.145 µs / 1.59 ns** | Static pre-JIT proof & 128-bit exact decimal |
| `shm_ipc_roundtrip_ns` / `hsm_rewrap_dek_us` | **10.31 ns / 1.620 µs** | Lock-free SPSC SHM IPC & HSM envelope re-wrap |
| `native_cpp_proxy_keepalive_rps` | **131,534.60 RPS** | Zero-copy Keep-Alive (**18.96 µs** p50 / **75.00 µs** p99) |
| `grpc_extproc_p50_us` / `ws_frame_inspect_p50_us` | **19.458 µs / 0.0032 µs** | Envoy `ext_proc` gRPC & RFC 6455 WS frame guard |
| `multimodal_scan_us` / `pickle_scan_us` | **0.274 µs / 0.064 µs** | PDF/PNG/JPEG injection & Pickle opcode RCE |
| `pii_scan_simd_mbs` / `prose_mbs` | **1,093.60 / 4,689.19 MB/s** | 64B NEON `vmaxvq_u8` trigger pre-filter |
| `sql_ast` / `shell_ast` / `deep_unpack` (p50) | **0.250 / 0.209 / 0.167 µs** | AST guards + bounded Base64/JSON unpacker |
| `raft_5node_commit_ms` / `crdt_converge_ms` | **1.191 ms / 0.286 ms** | 5-node signed Raft + 3-node CRDT gossip |
| `spiffe_uri_parse_ns` / `jwt_hs256` / `jwt_eddsa` | **90.24 ns / 2.152 µs / 52.732 µs** | Honest split SPIFFE & pinned JWT metrics |
| `forensic_bundle_seal_us` / `temporal_mtl_step_ns` | **308.38 µs / 10.83 ns** | Hybrid flight recorder & `O(1)` Past-Time MTL |
| `diff_fuzz` / `evo_fuzz` / `soak_ops` | **1,500,000 / 750,000 / 250,000** | Release + ASan+UBSan + TSan, `0` leaks/races |
| `hot_eval_heap_allocs` (`150,000` iters) | **0** | Strict zero-malloc hot evaluation guarantee |
| `redteam` / `owasp_llm` / `owasp_agentic` / `atlas` | **125/125 · 10/10 · 10/10 · 12/12** | 100% live kernel containment rate |

## Quickstart & 1-Command Reproduction
```bash
# Run all 8 watchdog gates (G1..G8) & regenerate benchmarks/latest.json
./scripts/verify.sh

# Standalone native proxy (Keep-Alive >130k RPS + gRPC ExtProc + media/model scan)
./build/bastion-proxy --bind 127.0.0.1 --port 8787 --workers 8

# Standalone native CLI (Phase 8 + CNSA 2.0 + ZK + SMT-LIB2 + HSM)
./build/bastion-vm --verify-x509
./build/bastion-vm --frost-demo
./build/bastion-vm --export-smt2
./build/bastion-vm --hsm-rewrap-demo
./build/bastion-vm --post-full
./build/bastion-vm --zk-demo
./build/bastion-vm --compliance-check cnsa2

# Python control plane & /ui 20-scenario live CISO Command Center
PYTHONPATH=runtime python3 -m bastion_vm.cli --serve --host 127.0.0.1 --port 8080
```

## Documentation & Bindings
- [Architecture](docs/ARCHITECTURE.md) | [Crypto Spec](docs/CRYPTO_SPEC.md) | [API Reference](docs/API.md) | [Threat Model](docs/THREAT_MODEL.md) | [Compliance Matrix](docs/COMPLIANCE_MATRIX.md) | [Buyer Guide](docs/ENTERPRISE_BUYER_GUIDE.md) | [Contract](CONTRACT.md)
- FFI: [C11 Umbrella](core/include/bastion_vm.h) | [C++20 RAII](core/include/bastion_vm.hpp) | [Rust](bindings/rust/bastion_vm.rs) | [Go](bindings/go/bastion_vm.go) | [TypeScript/ESM](bindings/ts/bastion_vm.mjs) | [Python SDK](runtime/bastion_vm/__init__.py)
- Deploy: [CMakeLists.txt](CMakeLists.txt) | [Dockerfile](Dockerfile) | [Helm Chart](deploy/helm/bastion-vm/Chart.yaml) | [systemd](deploy/bastion-proxy.service) | [Kubernetes](deploy/k8s-deployment.yaml)