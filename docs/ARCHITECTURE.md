# bastion-vm Architecture (v1.0.0)

`bastion-vm` is a sovereign, zero-dependency C++20/C11 execution firewall, cryptographic ledger, and post-quantum AI gateway shipped as:
- `libbastion_vm.{dylib,so}` — pure C11 ABI (`core/include/bastion_vm.h`, 59 headers) + header-only C++20 RAII SDK (`core/include/bastion_vm.hpp`)
- `bastion-vm` — standalone native CLI (`--post-full`, `--zk-demo`, `--jit-bench`, `--compliance-check`, `--dst-quick`, `--forensic-verify`, `--tls-serve`)
- `bastion-proxy` — multi-threaded native reverse proxy (kqueue/epoll, HTTP/1.1 Keep-Alive, chunked SSE, RFC 6455 WebSocket firewall, MCP Rug-Pull guard, optional TLS 1.3/mTLS, JWT/SPIFFE auth, on-demand hybrid Ed25519+ML-DSA-65 receipts)
- `runtime/bastion_vm` — Python 3.12 stdlib control plane (`/ui` 16-scenario CISO Command Center, `/v1/packs`, `/v1/hitl`, `/v1/metering/statement`, `/v1/zk/verify`, `/metrics`)
- `bindings/{rust,go,ts}` — zero-dependency Rust, Go cgo, and TypeScript/ESM SDKs

## Layered Execution Pipeline
```
Ingress (HTTP/1.1, SSE, WS RFC 6455, HTTP/2, TLS 1.3/mTLS, SHM IPC)
  -> Identity & Auth (JWT/OIDC alg-pinned EdDSA/HS256, SPIFFE, ABAC)
  -> Input Firewalls (UTF-8 Homoglyph/I18n, Deep Unpacker, Injection, SQL/Shell AST, SSRF, MCP Pinning)
  -> Policy Engine (3-Tier Hierarchy, Native JIT VM, 128-bit Fixed-Point BVM2, SMT Polytope, Temporal MTL)
  -> Execution Containment (APFS CoW Tx, macOS Seatbelt / Linux seccomp-bpf, Guard-Paged Enclave RAM)
  -> Egress Vault & Kill-Switch (StreamVault AEAD, 64B NEON PII, DLP/Entropy, Canary Token Trip)
  -> Consensus & Forensics (Ed25519-Signed Raft, CRDT Gossip, Encrypted WAL, RFC 6962, Flight Recorder, Continuous Auditor)
```

## Key Engineering Invariants
- **Micro-cell ceiling**: Every source file under `core/` and `runtime/` is strictly `<= 255` lines (CI hard gate `<= 300`).
- **Zero hot-path heap allocation**: `test_zero_malloc` proves `0` heap allocations over `100,000` full evaluation iterations using `bvm_arena_t`.
- **Dual-OS zero-warning perfection**: `-std=c++20 -Wall -Wextra -Werror -Wshadow -Wformat=2 -Wnull-dereference -O3 -pthread` on both macOS arm64 (Clang, `-march=armv8-a+crypto`) and Linux x86_64 (GCC-15), plus pure C11 `-std=c11 -Wall -Wextra -Werror` on all public headers.
- **Deterministic Simulation Testing**: 2,000 virtual chaos worlds verify Election Safety, Log Matching, CRDT Convergence, and Zero Split-Brain under drops, reordering, duplication, and partitions.
