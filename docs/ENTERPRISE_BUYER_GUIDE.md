# bastion-vm Enterprise Buyer Guide (v1.0.0)

## Why bastion-vm
- **Zero External Runtime Dependencies**: Pure C++20/C11 native core + Python 3.12 stdlib control plane. Eliminates third-party supply-chain CVEs and simplifies regulated air-gapped approvals.
- **Full CNSA 2.0 + Zero-Knowledge Compliance**: Ships `AES-256-GCM` (ARMv8 PMULL), `ML-KEM-768` (FIPS 203), `ML-DSA-65` (FIPS 204), `Hybrid Ed25519+ML-DSA-65`, RFC 8446 `TLS 1.3`, and Pedersen Range Proofs out of the box.
- **Deterministic Latency & Memory**: Native ARM64/x86_64 JIT policy VM, 128-bit exact micro-decimal arithmetic (zero IEEE-754 rounding drift), lock-free SHM IPC ring, and `0` heap allocations over `100,000` hot-path iterations.
- **Formally Verified Governance**: 4 SMT-verified regulatory policy packs (`PCI-DSS 4.0`, `HIPAA`, `ITAR/CNSA-2.0`, `EU AI Act`), Ed25519-signed Raft consensus proven across 2,000 DST chaos worlds, async M-of-N HITL quorum queue, and continuous drift auditor.

## Deployment Options
1. **Drop-In Native Proxy (`bastion-proxy`)**: Zero-code sidecar in front of OpenAI, Anthropic, Gemini, local vLLM/Ollama, WebSocket, and MCP servers.
2. **Kubernetes / Helm**: `deploy/helm/bastion-vm` ships hardened non-root manifests (`readOnlyRootFilesystem: true`, `seccompProfile: RuntimeDefault`, `drop: ["ALL"]`).
3. **Air-Gapped Offline Install**: Verify SHA-256 manifest and install with `deploy/airgap-install.sh`.
4. **Embedded SDKs**: Pure C11 (`bastion_vm.h`), C++20 RAII (`bastion_vm.hpp`), Python (`runtime/bastion_vm`), Rust (`bindings/rust`), Go (`bindings/go`), and zero-dep TypeScript/ESM (`bindings/ts`).

## Evaluation Checklist (1 Command)
```bash
./scripts/verify.sh
./build/bastion-vm --post-full --zk-demo --jit-bench
./build/bastion-vm --compliance-check pci
```
