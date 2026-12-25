# bastion-vm API Reference (v1.0.0)

## Native Binaries
- `build/bastion-vm`:
  - `--version`, `--self-test`, `--verify-ledger`, `--verify-license`
  - `--post` (Power-On Self-Test KAT suite + Ed25519-signed runtime binary attestation JSON)
  - `--pqc-demo` (live FIPS 203 ML-KEM-768 + X25519 Hybrid KEM round-trip JSON)
  - `--smt-equiv` (SMT-Lite polytope equivalence & 1-cent counterexample demo)
  - `--dlp-scan <text>` (source-code / SQL-AST / SWIFT / Shannon entropy DLP JSON)
  - `--eval-policy <file> <tool> <role> <path> <amount> <taint>`
  - `--diff-policy <a.pol> <b.pol>`, `--check-temporal`, `--check-ssrf <url>`
  - `--verify-bundle`, `--verify-consistency <m> <n>`, `--shamir-demo`, `--serve-native`
- `build/bastion-proxy`:
  - `--version`, `--bind <ip>`, `--port <port>`, `--upstream-host <ip>`, `--upstream-port <port>`, `--secondary-host <ip>`, `--secondary-port <port>`, `--workers <n>`
  - Persistent HTTP/1.1 Keep-Alive with `TCP_NODELAY` and bounded queue backpressure (`503`).
  - Native zero-Python endpoints: `GET /health`, `GET /healthz`, `GET /readyz` (POST + KMS seal gated), `GET /metrics` (Prometheus exposition), `POST /v1/verify`, `POST /v1/verify-batch` (Straus batch Ed25519), `POST /v1/chat/completions` & `POST /v1/messages` (including live chunked SSE streaming vault redaction/restore and mid-stream canary kill-switch abort) with `X-Bastion-Verdict` and Ed25519 `X-Bastion-Receipt` headers.

## Python Control Plane HTTP API (`runtime/bastion_vm/server.py`)
| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Appliance version, active policy version, KMS `kid`, Shamir seal state, live POST status & digest |
| `GET` | `/ui` | Zero-dependency dark industrial dashboard & 10-scenario live attack simulator |
| `GET` | `/metrics` | Prometheus text exposition metrics |
| `GET` | `/v1/audit/bundle` | RFC 6962 Merkle consistency proof bundle JSON |
| `GET` | `/v1/compliance/report` | SOC2 / HIPAA / EU AI Act report (`?format=html` supported) |
| `POST` | `/v1/chat/completions` | Guarded OpenAI-compatible proxy (supports SSE streaming) |
| `POST` | `/v1/verify` | Direct policy VM evaluation |
| `POST` | `/v1/verify-batch` | Batch Ed25519 signature verification (`bvm_ed25519_verify_batch`) |
| `POST` | `/v1/simulate` | Live C++20 10-scenario simulator (including `pqc_hybrid_kem` & `cluster_crdt_dlp`) |
| `POST` | `/v1/audit/consistency` | Prove append-only consistency between tree sizes `first_size` and `second_size` |
| `POST` | `/v1/policy/diff` | Formal policy-diff proof with counterexample |
| `POST` | `/v1/policy/reload` | Atomic Ed25519-signed policy hot-reload with anti-downgrade |
| `POST` | `/v1/quorum/approve` | M-of-N Ed25519 quorum verification |
| `POST` | `/v1/ledger/prove` | Selective-disclosure Merkle inclusion proof |

## FFI Bindings
- **Pure C11**: `#include "bastion_vm.h"` (`cc -std=c11 -Wall -Wextra -Werror`) — aggregates all `bvm_*.h` headers including `bvm_pqc.h`, `bvm_tunnel.h`, `bvm_post.h`, `bvm_cluster.h`, `bvm_rollout.h`, `bvm_smt_prover.h`, and `bvm_dlp.h`.
- **Rust (zero-dep)**: [bindings/rust/bastion_vm.rs](../bindings/rust/bastion_vm.rs)
- **Go (cgo)**: [bindings/go/bastion_vm.go](../bindings/go/bastion_vm.go)
- **Python (zero-dep ctypes)**: `from bastion_vm import BastionVM, KMSKeyring, EncryptedWAL, StreamVault, TemporalMTL, PolicyHierarchy, SchemaLinearGuard, SSRFEgressGuard, WireParser, IdempotencyCache, SIEMExporter, X25519, BatchEd25519, PQC, StartupPOST, ClusterCRDT, CanaryRollout, SMTPolytopeProver, DLPClassifier`
