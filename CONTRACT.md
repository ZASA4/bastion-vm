# bastion-vm Architectural Contract (v1.0.0)

Version Lock: `v1.0.0` (`BVM_VERSION_STRING = "1.0.0"`). No version bumps, tags, or releases.

## Subsystems
1. **Crypto Core (`bvm_crypto.h`)**: Pure C++20 FIPS SHA-256/SHA-512, HMAC-SHA256, RFC 8439 ChaCha20-Poly1305 AEAD, RFC 8032 Ed25519 (radix-2^51, canonical checks, torsion rejection), `bvm_secure_zero()`.
2. **Fuel-Bounded Policy VM (`bvm_vm.h`)**: Typed policy DSL compiler and zero-allocation register VM enforcing strict `max_fuel` termination (`BVM_ERR_FUEL_EXHAUSTED`).
3. **Signed Policy Bundles (`bvm_bundle.h`)**: Ed25519-signed compiled policy bundles with monotonic version anti-downgrade and atomic zero-downtime hot-reload.
4. **Static Policy Prover (`bvm_prover.h`)**: Contradiction detector (`ALLOW` vs `DENY`), shadowed-rule analyzer, and formal Policy-Diff prover with exact counterexamples.
5. **IFC Taint Engine (`bvm_ifc.h`)**: Lattice (`PUBLIC < INTERNAL < CONFIDENTIAL < SECRET` + `UNTRUSTED_EXT`), provenance graph, verified declassifiers, and sink non-interference enforcement.
6. **Injection Firewall (`bvm_injection.h`)**: Linear-time de-obfuscating normalizer (zero-width Unicode, Base64, Hex) scoring overrides, delimiters, system exfil, and markdown image exfil.
7. **BastionCaps (`bvm_caps.h`)**: Macaroon-style HMAC-SHA256-chained + Ed25519-anchored attenuable capability tokens for multi-agent delegation with monotonic caveat enforcement.
8. **M-of-N Quorum (`bvm_quorum.h`)**: Ed25519 multisig approval gate (`1 <= M <= N <= 16`) bound to `(action_sha256, nonce, expiry_epoch)` with distinct-signer deduplication.
9. **PII Scanner & AEAD Vault (`bvm_vault.h`)**: Linear-time zero-ReDoS secret/PII scanner (API keys, JWT, PEM, Luhn CC, MOD-97 IBAN, Email, IPv4, SSN, Phone) and ChaCha20-Poly1305 session vault.
10. **Canary Kill-Switch (`bvm_canary.h`)**: Session-bound HMAC-SHA256 honeytrap tokens (visible + zero-width) with Base64/URL-decoded outbound scanning and atomic `BVM_KILL_EXFIL`.
11. **CoW Transactions & Sandbox (`bvm_tx.h`, `bvm_sandbox.h`)**: macOS APFS `clonefile()` / POSIX rollback with SHA-256 manifest, plus env-scrubbed, `setrlimit`-bounded subprocess execution.
12. **Selective-Disclosure Ledger (`bvm_ledger.h`)**: Append-only hash-chained binary Merkle ledger with Ed25519 receipts and privacy-preserving inclusion proofs.
13. **Budget Circuit Breaker (`bvm_budget.h`)**: Per-tenant sliding-window rate limit, hard USD/token cap, cyclic loop detector, and local/cloud router.
14. **Anomaly Guard (`bvm_anomaly.h`)**: Online Welford/EWMA z-score behavioral drift detector tripping `BVM_ALERT_ANOMALY` / `BVM_THROTTLE`.
15. **Shadow Replay (`bvm_shadow.h`)**: Side-by-side `ENFORCE` vs `SHADOW` evaluator with exact divergence telemetry and historical ledger replay.
16. **Licensing & Zero-Malloc Arena (`bvm_license.h`, `bvm_arena.h`)**: Offline Ed25519 commercial license verifier and pre-allocated zero-heap hot-path arena.
17. **Runtime & Control Plane (`runtime/bastion_vm/`)**: Zero-dep Python `ctypes` SDK, OpenAI/Anthropic/Ollama HTTP+SSE proxy, MCP JSON-RPC 2.0 firewall, `/ui` dashboard, `/metrics`, and compliance reports.

## Engineering Invariants
- **Micro-Cell Law**: Every `*.h`, `*.hpp`, `*.cpp`, `*.py` under `core/` and `runtime/` strictly `<= 300` lines (target `<= 255`).
- **Zero Forbidden Markers**: No placeholder/unfinished markers or incomplete implementations anywhere in `core/` or `runtime/`.
- **Compiler & ABI Strictness**: C++20 `-Wall -Wextra -Werror -Wshadow -Wformat=2 -Wnull-dereference -O3 -pthread` on macOS arm64 & Linux x86_64; all `core/include/*.h` compile as pure C11 (`-std=c11 -Wall -Wextra -Werror`).
- **Zero-Warning Python**: Runtime tests pass with `-W error` and zero leaked sockets/threads.
- **8-Gate Verification (`./scripts/verify.sh`)**:
  - `G1`: Micro-Cell line ceiling (`<= 300` lines)
  - `G2`: Zero forbidden markers
  - `G3`: Parallel release build + pure C11 ABI check (+ native CLI self-test once added)
  - `G4`: ASan + UBSan test suite
  - `G5`: TSan test suite
  - `G6`: Release test suite (+ zero-malloc proof once added)
  - `G7`: Python runtime test suite (`-W error`)
  - `G8`: Benchmark telemetry artifact (`benchmarks/latest.json`) valid JSON
