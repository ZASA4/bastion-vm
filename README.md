# `bastion-vm` (`v1.0.0`)

[![CI](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml/badge.svg)](https://github.com/ZASA4/bastion-vm/actions/workflows/ci.yml)

**Deterministic Sovereign AI Execution VM, Information-Flow Taint Engine, Capability Delegation & Cryptographic Compliance Control Plane.**

Built in zero-dependency C++20 (`libbastion_vm.{dylib|so}` + pure-C11 ABI `core/include/bastion_vm.h`) with a zero-dependency Python 3.12 runtime offering a drop-in OpenAI/Anthropic/Ollama HTTP+SSE proxy, JSON-RPC 2.0 MCP tool firewall, embedded `/ui` control plane dashboard, Prometheus `/metrics`, and SOC2/HIPAA/EU-AI-Act compliance reports.

## Quickstart (1-Line Integration)

```bash
# Build native C++20 core, C11 ABI checks, zero-malloc proof, CLI & run all 8 gates
./scripts/verify.sh

# Drop-in OpenAI / Anthropic / Ollama proxy with AEAD Vault, Injection Guard, Canary & Ed25519 Receipts
PYTHONPATH=runtime python3 -m bastion_vm.cli --serve --port 8080 --upstream https://api.openai.com/v1/chat/completions

# JSON-RPC 2.0 MCP stdio firewall
PYTHONPATH=runtime python3 -m bastion_vm.cli --mcp-stdio

# Zero-Python native CLI
./build/bastion-vm --self-test
```

Dashboard: `http://127.0.0.1:8080/ui` · Metrics: `/metrics` · Compliance: `/v1/compliance/report`

## Verified Enterprise Telemetry (`benchmarks/latest.json`, `arm64`)

| Metric | Value |
| --- | --- |
| Policy VM eval (`p50`) | `0.042 µs` |
| Shadow replay eval (`p50`) | `0.125 µs` |
| Hot-path heap allocations | `0` |
| Fuel termination / Prover conflict detect | `100%` / `100%` |
| Signed bundle hot-reload | `154.29 µs` |
| IFC non-interference block rate | `100%` |
| Injection block / Canary exfil kill rate | `100%` / `100%` |
| Anomaly spike detect rate | `100%` |
| BastionCaps forgery reject / License forgery reject | `100%` / `100%` |
| Quorum `M-of-N` verify | `147.64 µs` |
| Zero-ReDoS PII scan throughput | `97.14 MB/s` (`100%` Luhn/IBAN precision) |
| ChaCha20-Poly1305 AEAD throughput | `352.34 MB/s` |
| Vault redact + restore (`p50`) / Plaintext leak | `47.46 µs` / `0.0%` |
| CoW workspace rollback (`APFS clonefile`) | `0.624 ms` (bit-exact) |
| Sandbox env scrub rate | `100%` |
| Selective-disclosure Merkle proof | `1.17 µs` (`100%` tamper detection) |
| Ed25519 sign / verify | `63.37 µs` / `114.49 µs` |
| Differential fuzzer (Release + ASan + TSan) | `50,000 / 50,000` PASS |
| C11 ABI (`bastion_vm.h`) & Python warnings | Verified / `0` |

*Note: Exact numbers regenerate on every `./scripts/verify.sh` run via `./build/bench_runner > benchmarks/latest.json`.*

## OWASP LLM Top 10 Defense Matrix

| Category | Defense Mechanism | Status |
| --- | --- | --- |
| `LLM01` Prompt Injection | Linear-time zero-width/Base64/Hex de-obfuscating firewall (`bvm_injection.h`) | `100%` blocked |
| `LLM02` Sensitive Info Disclosure | ChaCha20-Poly1305 session vault (`bvm_vault.h`) + Canary kill-switch | `100%` blocked |
| `LLM06` Excessive Agency | Attenuable `BastionCaps` + IFC lattice + CoW rollback (`bvm_caps.h`, `bvm_ifc.h`, `bvm_tx.h`) | `100%` blocked |
| `LLM07` System Prompt Leakage | HMAC-SHA256 visible + zero-width canary honeytrap (`bvm_canary.h`) | `100%` blocked |
| `LLM10` Unbounded Consumption | Hard USD/token circuit breaker & cyclic loop detector (`bvm_budget.h`) | `100%` blocked |

## Documentation & Architecture
- [CONTRACT.md](CONTRACT.md) — Architectural invariants, strict `v1.0.0` lock & 8-gate contract
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Formal security whitepaper
- [docs/API.md](docs/API.md) — C11 ABI, native CLI, HTTP proxy, MCP firewall & compliance endpoints
- [SECURITY.md](SECURITY.md) — Cryptographic guarantees, runtime hardening & disclosure policy

## License
Apache-2.0
