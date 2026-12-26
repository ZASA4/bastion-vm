# bastion-vm Enterprise Buyer Guide (v1.0.0)

## Why bastion-vm
- **Zero External Runtime Dependencies**: Pure C++20/C11 native core (**63 subsystems**) + Python 3.12 stdlib control plane. Eliminates third-party supply-chain CVEs and simplifies regulated air-gapped approvals.
- **Enterprise PKI, Threshold Keys & HSM**: Strict canonical DER X.509 v3 + CRL + SPIFFE SVID mTLS, FROST `3-of-5` threshold Ed25519 signing (zero single-point private key), and a PKCS#11-aligned HSM provider interface with online DEK re-wrapping.
- **Full CNSA 2.0 + Zero-Knowledge Compliance**: `AES-256-GCM` 8-block Karatsuba PMULL (**6.34 GB/s**), `ML-KEM-768`, `ML-DSA-65`, `Hybrid Ed25519+ML-DSA-65`, RFC 8446 `TLS 1.3`, Straus MSM ZK range proofs, and 1-of-K ZK set-membership proofs.
- **Deterministic Latency, Pre-JIT Safety & Supply-Chain Defense**: Mandatory eBPF-grade static bytecode verifier + SMT-LIB2 `QF_LIRA` exporter, zero-copy Keep-Alive proxy (**131k+ RPS**), `0` heap allocs over `150,000` hot-path iters, PNG/JPEG/PDF multimodal scanner, and Pickle/Safetensors/GGUF/SLSA v1 model firewall.

## Deployment Options
1. **Drop-In Native Proxy (`bastion-proxy`)**: Zero-code HTTP/SSE/WS/gRPC `ext_proc` sidecar for OpenAI, Anthropic, Gemini, Envoy/Istio, local vLLM/Ollama, and MCP servers.
2. **Kubernetes / Helm**: `deploy/helm/bastion-vm` ships hardened non-root manifests (`readOnlyRootFilesystem: true`, `seccompProfile: RuntimeDefault`, `drop: ["ALL"]`).
3. **Air-Gapped Offline Install**: Verify SHA-256 manifest and install with `deploy/airgap-install.sh`.
4. **Embedded SDKs**: Pure C11 (`bastion_vm.h`), C++20 RAII (`bastion_vm.hpp`), Python (`runtime/bastion_vm`), Rust (`bindings/rust`), Go (`bindings/go`), and zero-dep TypeScript/ESM (`bindings/ts`).

## Evaluation Checklist (1 Command)
```bash
./scripts/verify.sh
./build/bastion-vm --verify-x509 && ./build/bastion-vm --frost-demo && ./build/bastion-vm --hsm-rewrap-demo
./build/bastion-vm --export-smt2 && ./build/bastion-vm --compliance-check cnsa2
```