# bastion-vm Enterprise Compliance Matrix (v1.0.0)

| Control Requirement | SOC2 Type II | HIPAA 164.312 | EU AI Act | NIST AI RMF | bastion-vm Control |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Logical access & least privilege | CC6.1, CC6.3 | 164.312(a)(1) | Art. 14 | GOVERN 1.2 | `bvm_caps.h`, `bvm_quorum.h`, `bvm_hierarchy.h` |
| Encryption in transit/at rest & key lifecycle | CC6.6, CC6.7 | 164.312(a)(2)(iv) | Art. 15 | MANAGE 2.4 | `bvm_crypto.h` (NEON ChaCha20, X25519), `bvm_kms.h` (HKDF, Shamir 3-of-5, KRL) |
| PII/PHI redaction across streaming I/O | CC6.1, P4.1 | 164.514(b) | Art. 10 | MEASURE 2.6 | `bvm_vault.h`, `bvm_stream_vault.h` (0% chunk-split leakage) |
| Immutable, tamper-evident audit logging | CC7.2, CC7.3 | 164.312(b) | Art. 12 | MEASURE 2.7 | `bvm_ledger.h`, `bvm_wal.h` (fsync AEAD WAL + RFC 6962 proofs) |
| Continuous monitoring & SIEM integration | CC7.2 | 164.308(a)(1)(ii)(D) | Art. 12, Art. 72 | MANAGE 4.1 | `bvm_siem.h` (RFC 5424/CEF, OTLP-JSON, HMAC webhook), `bvm_anomaly.h` |
| Prompt-injection, SSRF & agency containment | CC6.6, CC6.8 | 164.312(c)(1) | Art. 15 | MAP 5.1, MEASURE 2.7 | `bvm_injection.h`, `bvm_ifc.h`, `bvm_schema.h`, `bvm_ssrf.h`, `bvm_temporal.h` |
| Safe rollback & OS kernel sandboxing | CC7.4, CC7.5 | 164.308(a)(7) | Art. 14 | MANAGE 2.2 | `bvm_tx.h` (APFS CoW), `bvm_sandbox.h` (Seatbelt + `setrlimit`) |
| Reproducible security verification | CC8.1 | 164.308(a)(8) | Art. 9, Art. 15 | MEASURE 2.1 | `./scripts/verify.sh` (G1..G8), 150k differential fuzz, 10/10 OWASP report |
