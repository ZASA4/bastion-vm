# bastion-vm API Reference (v1.0.0)

## Native Binaries
- `build/bastion-vm`:
  - `--version`, `--self-test`, `--verify-ledger`, `--verify-license`
  - `--eval-policy <file> <tool> <role> <path> <amount> <taint>`
  - `--diff-policy <a.pol> <b.pol>`
  - `--check-temporal`, `--check-ssrf <url>`, `--verify-bundle`
  - `--verify-consistency <m> <n>`, `--shamir-demo`, `--serve-native`
- `build/bastion-proxy`:
  - `--version`, `--bind <ip>`, `--port <port>`, `--upstream-host <ip>`, `--upstream-port <port>`, `--secondary-host <ip>`, `--secondary-port <port>`, `--workers <n>`
  - Serves `GET /health`, `POST /v1/verify`, `POST /v1/chat/completions`, `POST /v1/messages` with `X-Bastion-Verdict` and Ed25519 `X-Bastion-Receipt` headers.

## Python Control Plane HTTP API (`runtime/bastion_vm/server.py`)
| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Appliance version, active policy version, KMS `kid`, Shamir seal state |
| `GET` | `/ui` | Zero-dependency dark industrial dashboard & 8-scenario attack simulator |
| `GET` | `/metrics` | Prometheus text exposition metrics |
| `GET` | `/v1/audit/bundle` | RFC 6962 Merkle consistency proof bundle JSON |
| `GET` | `/v1/compliance/report` | SOC2 / HIPAA / EU AI Act report (`?format=html` supported) |
| `POST` | `/v1/chat/completions` | Guarded OpenAI-compatible proxy (supports SSE streaming) |
| `POST` | `/v1/verify` | Direct policy VM evaluation |
| `POST` | `/v1/verify-batch` | Batch Ed25519 signature verification (`bvm_ed25519_verify_batch`) |
| `POST` | `/v1/simulate` | Live C++20 8-scenario attack simulator returning latency, receipt & CEF |
| `POST` | `/v1/audit/consistency` | Prove append-only consistency between tree sizes `first_size` and `second_size` |
| `POST` | `/v1/policy/diff` | Formal policy-diff proof with counterexample |
| `POST` | `/v1/policy/reload` | Atomic Ed25519-signed policy hot-reload with anti-downgrade |
| `POST` | `/v1/quorum/approve` | M-of-N Ed25519 quorum verification |
| `POST` | `/v1/ledger/prove` | Selective-disclosure Merkle inclusion proof |

## FFI Bindings
- **Pure C11**: `#include "bastion_vm.h"` (`cc -std=c11 -Wall -Wextra -Werror`)
- **Rust (zero-dep)**: [bindings/rust/bastion_vm.rs](../bindings/rust/bastion_vm.rs)
- **Go (cgo)**: [bindings/go/bastion_vm.go](../bindings/go/bastion_vm.go)
- **Python (zero-dep ctypes)**: `from bastion_vm import BastionVM, KMSKeyring, EncryptedWAL, StreamVault, TemporalMTL, PolicyHierarchy, SchemaLinearGuard, SSRFEgressGuard, WireParser, IdempotencyCache, SIEMExporter, X25519, BatchEd25519`
