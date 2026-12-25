# `bastion-vm` v1.0.0 — Formal Security Architecture

`bastion-vm` is a deterministic, sovereign AI execution kernel written in strict C++20 with a pure-C11 ABI (`core/include/bastion_vm.h`) and a zero-dependency Python 3.12 runtime (`runtime/bastion_vm/`).

## 1. Execution Pipeline

```text
Request -> License / Budget / Loop Guard -> Anomaly Guard (EWMA z-score)
        -> Signed Policy Bundle VM (fuel-bounded) + Shadow Evaluator
        -> De-obfuscating Injection Firewall (Unicode/Base64/Hex)
        -> IFC Non-Interference Lattice + BastionCaps + M-of-N Quorum
        -> Canary Honeytrap Injection -> ChaCha20-Poly1305 AEAD Vault Redact
        -> Upstream Model (JSON/SSE) or CoW-Sandboxed MCP Tool Execution
        -> Outbound Canary Kill-Switch -> Vault Restore
        -> Selective-Disclosure Merkle Audit Ledger (Ed25519 Receipt)
```

## 2. Cryptographic Core (`bvm_crypto.h`)
- **FIPS 180-4 SHA-256 / SHA-512 & RFC 4231 HMAC-SHA256**: Pure C++20 implementations with constant-time equality (`bvm_ct_equal`) and volatile wipe (`bvm_secure_zero`).
- **RFC 8439 ChaCha20-Poly1305 AEAD**: Validated against Section 2.8.2 test vectors; per-session keys are derived via HMAC-SHA256 with placeholder tokens bound as Associated Authenticated Data (AAD).
- **RFC 8032 Ed25519**: Radix-2^51 field arithmetic over `2^255 - 19`, canonical scalar reduction (`S < L`), canonical point encoding (`y < p`), and cofactor-8 small-order torsion-point rejection.

## 3. Fuel-Bounded Policy Register VM (`bvm_vm.h`)
Policies compile from a typed DSL (`ALLOW`, `DENY`, `REQUIRE_APPROVAL` with `tool`, `role in [...]`, `amount`, `taint_level`, `path_under`, `and`/`or`/`not`) into fixed-size bytecode (`bvm_program_t`). Before execution, the verifier enforces opcode validity, register bounds (`< 16`), jump targets (`< code_len`), and string-pool slices. Every instruction consumes 1 fuel unit; exhausting `max_fuel` fails closed with `BVM_ERR_FUEL_EXHAUSTED`. Hot-path execution performs zero heap allocations (`test_zero_malloc`: `hot_eval_heap_allocs == 0`).

## 4. Signed Policy Bundles & Atomic Hot-Reload (`bvm_bundle.h`)
Compiled programs are canonicalized, hashed with SHA-256, and signed with Ed25519 alongside a monotonic `bundle_version` and `tenant_id`. `bvm_bundle_hot_reload()` verifies authenticity and rejects equal or older versions (`BVM_ERR_DOWNGRADE`) before acquiring an exclusive `std::shared_mutex` lock to swap the active policy, retaining the last valid policy on any failure.

## 5. Static Policy Prover (`bvm_prover.h`)
The prover extracts predicate atoms and numeric boundaries from Policies A and B to build a representative witness partition, then evaluates compiled bytecode to detect contradictory overlaps (`ALLOW` vs `DENY`), shadowed/unreachable rules, and **Policy-Diff** relations (`EQUIVALENT`, `MORE_RESTRICTIVE`, `WIDENS_SURFACE`, `INCOMPARABLE`) with exact counterexample tuples.

## 6. Information-Flow Control (IFC) Non-Interference (`bvm_ifc.h`)
Data items carry a confidentiality lattice label (`PUBLIC < INTERNAL < CONFIDENTIAL < SECRET`) and an integrity flag (`BVM_TAINT_UNTRUSTED_EXT`). Taint propagates monotonically along directed provenance edges (cycle-safe BFS). Flows to sinks (`SHELL`, `SQL`, `HTTP_OUT`, `FS_WRITE`, `FIN_TX`) fail closed with `BVM_ERR_TAINT_VIOLATION` unless explicitly cleared by an Ed25519-signed declassifier gate.

## 7. Prompt-Injection Firewall & Canary Kill-Switch (`bvm_injection.h`, `bvm_canary.h`)
- **Injection Guard**: Linear-time zero-ReDoS normalizer stripping zero-width UTF-8 smuggling (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2064`, `U+FEFF`, `U+00AD`), decoding embedded Base64 and Hex payloads, and scoring instruction overrides, role-delimiter hijacks, system-prompt exfiltration, jailbreaks, and markdown image exfiltration.
- **Canary Kill-Switch**: Session-bound HMAC-SHA256 honeytrap tokens emitted in visible and zero-width forms; outbound scanning inspects raw text, substrings, zero-width bitstreams, URL-decoded strings, and Base64 tokens, tripping an atomic `BVM_ERR_KILL_EXFIL` latch on match.

## 8. Capability Delegation & M-of-N Quorum (`bvm_caps.h`, `bvm_quorum.h`)
- **BastionCaps**: Macaroon-style tokens anchored by an Ed25519 signature over the root HMAC-SHA256 tag. Sub-agents attenuate tokens offline (`bvm_cap_attenuate`) by chaining HMAC caveats; widening, truncation, expiry replay, tool/path escapes, or network re-enablement fail closed.
- **M-of-N Quorum**: Binds `(action_sha256, nonce, expiry_epoch)` to `1 <= M <= N <= 16` distinct authorized Ed25519 signers with strict deduplication.

## 9. Encrypted Vault, CoW Transactions & Subprocess Sandbox (`bvm_vault.h`, `bvm_tx.h`, `bvm_sandbox.h`)
- **Zero-ReDoS PII Scanner & Vault**: Single-pass detection of API keys, JWTs, PEM private keys, Luhn-validated cards, MOD-97 IBANs, emails, IPv4, SSNs, and phone numbers; secrets are encrypted in RAM with ChaCha20-Poly1305 (`<BVM_SECRET_N>`) and isolated per session key.
- **CoW Rollback**: Uses native macOS APFS `clonefile()` with portable POSIX fallback, canonical path jail enforcement (`BVM_ERR_PATH_JAIL`), and SHA-256 manifest verification on rollback.
- **Subprocess Sandbox**: Strips secret environment variables (`OPENAI_*`, `ANTHROPIC_*`, `AWS_*`, `GITHUB_TOKEN`, `*SECRET*`, `*API_KEY*`, `*PASSWORD*`) prior to `fork`/`execve`, enforces `RLIMIT_CPU` and `RLIMIT_FSIZE`, confines `cwd`, and kills runaways on timeout.

## 10. Selective-Disclosure Audit Ledger, Anomaly Guard, Shadow Replay & Licensing
- **Audit Ledger (`bvm_ledger.h`)**: Hash-chained append-only ledger storing paired leaves per event (public verdict leaf + salted confidential payload leaf). Auditors verify binary Merkle inclusion proofs for verdicts without seeing confidential prompts/responses.
- **Budget & Loop Guard (`bvm_budget.h`)**: Per-tenant sliding-window rate limits, hard USD/token caps (checked before charging to prevent overspend), `A->B->A->B` / `A->A->A` loop detection, and deterministic local-Ollama vs. cloud routing.
- **Anomaly Guard (`bvm_anomaly.h`)**: Online Welford/EWMA z-score tracker over tool velocity, token burn, and secret access; extreme spikes trigger `BVM_ANOMALY_THROTTLE` without poisoning baseline statistics.
- **Shadow Replay (`bvm_shadow.h`)**: Evaluates candidate policies side-by-side against active enforcement or replays historical `AuditLedger` records to quantify `would_block`, `would_allow`, and `would_require_approval`.
- **Offline Licensing (`bvm_license.h`)**: Air-gapped Ed25519-signed commercial keys (`COMMUNITY`, `PRO`, `ENTERPRISE`) enforcing feature bitmasks, tenant caps, and validity epochs.
