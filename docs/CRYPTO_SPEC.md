# bastion-vm Cryptographic Specification (v1.0.0)

Zero external cryptographic libraries. All primitives are implemented in pure C++20 with ARMv8 hardware acceleration guarded by `#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)` and bit-exact portable scalar parity for x86_64 CI.

## CNSA 2.0 & Classical Suite
| Primitive | Standard | Parameters / Path | Verification |
| :--- | :--- | :--- | :--- |
| **AES-256-GCM** | NIST SP 800-38D | 256-bit key, 96-bit IV, 128-bit tag; ARMv8 `vaeseq_u8`+`vmull_p64` PMULL & constant-time scalar | Official NIST vectors + HW==Scalar parity |
| **ChaCha20-Poly1305** | RFC 8439 | 256-bit key, 96-bit nonce, 128-bit tag; NEON & portable scalar | RFC 8439 KATs + parity |
| **SHA-256 / SHA-512 / HMAC** | FIPS 180-4 / RFC 2104 | ARMv8 `vsha256hq_u32` fast path & scalar | FIPS vectors + POST KAT |
| **SHA-3 / SHAKE128 / SHAKE256** | FIPS 202 | Keccak-f[1600] sponge | Official NIST vectors |
| **ML-KEM-768** | FIPS 203 | `k=3, n=256, q=3329`, implicit rejection; hybrid with X25519 | Determinism + decaps tamper reject |
| **ML-DSA-65** | FIPS 204 | `k=6, l=5, q=8380417, gamma1=2^19, gamma2=(q-1)/32, tau=49, beta=196, omega=55` | Hybrid Ed25519+ML-DSA-65 (both required) |
| **Ed25519 / Batch16** | RFC 8032 | Canonical `S < L`, torsion reject, randomized batch verification | RFC 8032 vectors + batch tamper |
| **X25519** | RFC 7748 | Radix-2^51 128-bit field arithmetic | RFC 7748 vectors |
| **HKDF / Shamir** | RFC 5869 / GF(256) | `Shamir Root (3-of-5) -> HKDF KEK -> Random DEK` envelope KMS | Rotation, AAD bind, rewrap |

## Zero-Knowledge Compliance Range Proofs (`bvm_zk_proof.h`)
- Pedersen commitment on Curve25519 prime-order subgroup: $C = v \cdot G + r \cdot H$, where $H = \text{HashToPoint}(\text{"BASTION\_ZK\_H\_GEN\_V1"})$ has unknown discrete log relative to $G$.
- Non-interactive 32-bit bit-decomposition Cramer-Damgard-Schoenmakers 1-of-2 Sigma OR-Proof bound via SHA-512 Fiat-Shamir to `(policy_hash || tenant_id || context)` proves $0 \le v \le \text{max\_limit}$ without disclosing $v$ or identity.

## Transport Security (`bvm_tls13.h`)
- RFC 8446 1-RTT TLS 1.3 handshake with hybrid `X25519 + ML-KEM-768` KeyShare, Ed25519 `CertificateVerify`, optional mutual TLS (mTLS), `AES-256-GCM-SHA256` (`0x1302`) and `ChaCha20-Poly1305-SHA256` (`0x1303`), monotonic anti-replay sequence numbers, and `KeyUpdate` rekeying.

## Memory Protection & Timing Assurance
- Guard-paged enclave memory (`bvm_enclave_mem.h`): `mmap` bracketed by two `PROT_NONE` guard pages, `mlock()` pinning when permitted, `MADV_DONTDUMP`/`MADV_ZERO_WIRED_PAGES`, randomized leading/trailing canaries, and `bvm_secure_zero()` wipe on free.
- All secret comparisons use branchless `bvm_ct_equal()`. Empirical Dudect Welch's t-test verification is introduced in Phase 7 (`build/test_dudect`).
