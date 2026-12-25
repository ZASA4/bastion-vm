# Security Policy (`bastion-vm` v1.0.0)

## Supported Versions
| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Cryptographic Guarantees
- Hashing: Pure C++20 FIPS 180-4 SHA-256 / SHA-512 and RFC 4231 HMAC-SHA256.
- Authenticated Encryption: RFC 8439 ChaCha20-Poly1305 AEAD with per-session HMAC-derived keys and token AAD binding.
- Signatures: RFC 8032 Ed25519 (radix-2^51 arithmetic, canonical scalar `S < L`, canonical point `y < p`, cofactor-8 torsion-point rejection).
- Memory Hygiene: Key material and decrypted vault plaintext buffers are wiped via `bvm_secure_zero()` (volatile byte write barrier).

## Runtime Hardening Controls
- Fail-closed fuel-bounded policy register VM (zero dynamic allocation on hot path).
- Signed policy bundle hot-reload with strict monotonic version anti-downgrade.
- Environment-variable scrubbing for sandboxed subprocesses (`OPENAI_*`, `ANTHROPIC_*`, `AWS_*`, `GITHUB_TOKEN`, `*SECRET*`, `*API_KEY*`, `*PASSWORD*`).
- Hard HTTP body limits (`2 MiB`, `413`), strict JSON `Content-Type` (`415`), optional constant-time `BASTION_API_KEY` Bearer auth (`401`), and `10s` socket timeout.
- Non-root container execution (`USER bastion`).

## Reporting Vulnerabilities
Please disclose security vulnerabilities privately via GitHub Security Advisories on `ZASA4/bastion-vm`. Include reproduction steps, affected subsystem header (`core/include/bvm_*.h` or `runtime/bastion_vm/*.py`), and expected vs. actual behavior. We target initial triage within 48 hours.
