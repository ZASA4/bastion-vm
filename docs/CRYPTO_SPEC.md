# bastion-vm Cryptographic Specification (v1.0.0)

Zero external cryptographic libraries. All primitives are implemented in pure C++20 with ARMv8 hardware acceleration guarded by `#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)` and bit-exact portable scalar parity for x86_64 CI.

## CNSA 2.0, PKI, Threshold & Classical Suite
| Primitive | Standard | Parameters / Path | Verification |
| :--- | :--- | :--- | :--- |
| **AES-256-GCM** | NIST SP 800-38D | 8-block pipelined ARMv8 `vaeseq_u8` CTR + 8-block Karatsuba PMULL GHASH (`>6.3 GB/s`) & constant-time scalar | Official NIST vectors + HW==Scalar parity up to 64 KB |
| **ChaCha20-Poly1305** | RFC 8439 | 256-bit key, 96-bit nonce, 128-bit tag; NEON & portable scalar | RFC 8439 KATs + parity |
| **SHA-256 / SHA-512 / HMAC** | FIPS 180-4 / RFC 2104 | ARMv8 `vsha256hq_u32` fast path & scalar | FIPS vectors + POST KAT |
| **SHA-3 / SHAKE128 / SHAKE256** | FIPS 202 | Keccak-f[1600] sponge | Official NIST vectors |
| **ML-KEM-768** | FIPS 203 | `k=3, n=256, q=3329`, implicit rejection; hybrid with X25519 | Determinism + decaps tamper reject |
| **ML-DSA-65** | FIPS 204 | `k=6, l=5, q=8380417`, hoisted NTT; Hybrid Ed25519+ML-DSA-65 | Both classical + PQ required |
| **Ed25519 / Batch16** | RFC 8032 | Canonical `S < L`, torsion reject, randomized batch verification | RFC 8032 vectors + batch tamper |
| **FROST Threshold Ed25519** | RFC 9591-aligned | Feldman VSS DKG + 2-round `t-of-n` (`2 <= t <= n <= 16`); zero single-point private key; outputs standard 64B RFC 8032 `(R, S)` | `3-of-5` DKG, cheating dealer & partial-sig blame |
| **X.509 v3 PKI & CRL** | RFC 5280 | Strict canonical ASN.1 DER (rejects BER non-minimal lengths/trailing bytes), `BasicConstraints`, `pathLen`, signed CRL, SAN URI SPIFFE SVID (`OID 2.5.29.17`) | 3-tier chain + tamper/expired/revoked rejection |
| **X25519** | RFC 7748 | Radix-2^51 128-bit field arithmetic | RFC 7748 vectors |
| **HKDF / Shamir / HSM** | RFC 5869 / GF(256) / PKCS#11 | `Shamir Root (3-of-5) -> HKDF KEK -> Random DEK`; pluggable HSM vtable with `SIGN_ONLY`/`WRAP_ONLY` & online DEK re-wrapping | Rotation, usage enforcement, enclave zeroization |

## Zero-Knowledge Compliance Proofs (`bvm_zk_proof.h`)
- **Pedersen Range Proof**: $C = v \cdot G + r \cdot H$ with 32-bit bit-decomposition 1-of-2 Sigma OR-proofs verified via randomized simultaneous multi-scalar multiplication (4-bit windowed Pippenger/Straus MSM, cutting verify time from `6.35 ms` to `~2.12 ms`).
- **Set-Membership Proof**: Cramer-Damgard-Schoenmakers 1-of-K (`K <= 16`) Schnorr OR-proof proving membership in an authorized public-key set without revealing which member.

## Transport Security (`bvm_tls13.h`) & Memory Protection (`bvm_enclave_mem.h`)
- RFC 8446 1-RTT TLS 1.3 handshake with hybrid `X25519 + ML-KEM-768`, Ed25519/X.509 mTLS verification, anti-replay sequence counters, and `KeyUpdate` rekeying.
- Enclave memory uses `PROT_NONE` guard pages, `mlock()`, randomized canaries, and `bvm_secure_zero()` wipe. All secret checks use branchless `bvm_ct_equal()`, empirically verified by `build/test_dudect`.