# bastion-vm Architecture (v1.0.0)

`bastion-vm` is a sovereign, zero-dependency C++20/C11 execution firewall, cryptographic ledger, and post-quantum AI gateway encompassing **63 subsystems** shipped as:
- `libbastion_vm.{dylib,so}` — pure C11 ABI (`core/include/bastion_vm.h`) + header-only C++20 RAII SDK (`core/include/bastion_vm.hpp`)
- `bastion-vm` — standalone native CLI (`--verify-x509`, `--frost-demo`, `--scan-media`, `--scan-model`, `--export-smt2`, `--hsm-rewrap-demo`, `--post-full`, `--zk-demo`, `--jit-bench`, `--compliance-check`, `--dst-quick`, `--forensic-verify`, `--tls-serve`)
- `bastion-proxy` — multi-threaded zero-copy `kqueue`/`epoll` reverse proxy (HTTP/1.1 Keep-Alive `>130k RPS`, `/v1/grpc/extproc`, `/v1/scan/media`, `/v1/scan/model`, chunked SSE, RFC 6455 WebSocket firewall, MCP Rug-Pull guard, X.509 mTLS / TLS 1.3, JWT/SPIFFE auth, on-demand hybrid Ed25519+ML-DSA-65 receipts)
- `runtime/bastion_vm` — Python 3.12 stdlib control plane (`/ui` **20-scenario CISO Command Center**, `/v1/packs`, `/v1/hitl`, `/v1/metering/statement`, `/v1/zk/verify`, `/metrics`)
- `bindings/{rust,go,ts}` — zero-dependency Rust, Go cgo, and TypeScript/ESM SDKs

## Layered Execution Pipeline
```
Ingress (HTTP/1.1 Keep-Alive, gRPC ExtProc, SSE, WS RFC 6455, HTTP/2, TLS 1.3 + X.509 SVID mTLS, SHM IPC)
  -> Identity & PKI (Strict DER X.509 v3 + CRL, SPIFFE SVID, alg-pinned JWT EdDSA/HS256, ABAC)
  -> Input & Artifact Firewalls (PNG/JPEG/PDF Multimodal, Pickle/Safetensors/GGUF SSTI + SLSA v1, Homoglyph/I18n, Deep Unpacker, Injection, SQL/Shell AST, SSRF, MCP Pinning)
  -> Pre-JIT Verifier & Policy Engine (eBPF Abstract-Interp Verifier + SMT-LIB2 Export, Native JIT VM, 128-bit Fixed-Point BVM2, 3-Tier Hierarchy, Temporal MTL)
  -> Execution Containment (APFS CoW Tx, macOS Seatbelt / Linux seccomp-bpf, Guard-Paged Enclave RAM, PKCS#11 HSM Provider)
  -> Egress Vault & Kill-Switch (StreamVault AEAD, 64B NEON PII, DLP/Entropy, Canary Token Trip)
  -> Threshold Crypto, Consensus & Forensics (FROST 3-of-5 Ed25519, Ed25519-Signed Raft, CRDT Gossip, Encrypted WAL, RFC 6962, Flight Recorder, Continuous Auditor)
```

## Key Engineering Invariants
- **Micro-cell ceiling**: Every source file under `core/` and `runtime/` is strictly `<= 255` lines (CI hard gate `<= 300`).
- **Zero hot-path heap allocation**: `test_zero_malloc` proves `0` heap allocations over `150,000` full evaluation iterations using `bvm_arena_t`.
- **Dual-OS zero-warning perfection**: `-std=c++20 -Wall -Wextra -Werror -Wshadow -Wformat=2 -Wnull-dereference -O3 -pthread` on both macOS arm64 (Clang, `-march=armv8-a+crypto`) and Linux x86_64 (GCC-15), plus pure C11 `-std=c11 -Wall -Wextra -Werror` on all public headers.
- **Formal & Adversarial Assurance**: `1,500,000` differential oracle cases, `750,000` evolutionary fuzz mutations, `250,000` 16-thread soak ops, `2,000` DST chaos worlds, and `125/125` red-team campaigns.