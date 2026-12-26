# bastion-vm Enterprise Compliance Matrix (v1.0.0)

| Control Domain | PCI-DSS 4.0 | HIPAA 164.312 | SOC2 Type II | EU AI Act | NIST AI RMF | CNSA 2.0 | bastion-vm Implementation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Access Control, PKI & Quorum | Req 7, 8 | 164.312(a)(1) | CC6.1, CC6.3 | Art. 14 | GOVERN 1.2 | N/A | `bvm_x509.h` (DER/CRL/SVID), `bvm_auth.h`, `bvm_caps.h`, `bvm_hitl.h`, `bvm_tenant.h` |
| Quantum-Resistant, Threshold & HSM | Req 3.5, 4.2 | 164.312(a)(2)(iv) | CC6.6, CC6.7 | Art. 15 | MANAGE 2.4 | Compliant | `bvm_aes_gcm.h` (PMULL), `bvm_pqc.h`, `bvm_mldsa.h`, `bvm_frost.h`, `bvm_hsm.h`, `bvm_tls13.h` |
| Privacy-Preserving Proofs | Req 3.4 | 164.514(b) | P4.1 | Art. 10 | MEASURE 2.6 | N/A | `bvm_zk_proof.h` (Straus MSM range + CDS 1-of-K set-membership) |
| Multimodal & PII/PHI Redaction | Req 3.3, 3.4 | 164.514(b) | CC6.1, P4.1 | Art. 10 | MEASURE 2.6 | N/A | `bvm_multimodal.h`, `bvm_stream_vault.h`, `bvm_dlp.h`, `bvm_i18n_guard.h`, `bvm_ws_h2.h` |
| AI Supply-Chain Integrity | Req 6.2, 6.4 | 164.312(c)(1) | CC6.6, CC8.1 | Art. 15 | MAP 5.1 | Hybrid SLSA | `bvm_model_guard.h` (Pickle/Safetensors/GGUF/SLSA v1), `bvm_mcp_pin.h`, `bvm_post.h` |
| Immutable Audit, Forensics & Drift | Req 10 | 164.312(b) | CC7.2, CC7.3 | Art. 12 | MEASURE 2.7 | ML-DSA-65 | `bvm_wal.h`, `bvm_ledger.h`, `bvm_forensics.h`, `bvm_auditor.h`, `bvm_metering.h` |
| Pre-JIT Formal Proofs & Consensus | Req 6.3 | 164.308(a)(8) | CC8.1 | Art. 9 | MEASURE 2.1 | Pack #3 | `bvm_static_verify.h` (eBPF + SMT-LIB2), `bvm_packs.h`, `bvm_raft.h`, `bvm_dst.h` |
| Service Mesh, Sandbox & Air-Gap | Req 1, 2 | 164.308(a)(7) | CC7.4, CC7.5 | Art. 14 | MANAGE 2.2 | Offline | `bvm_grpc.h` (ExtProc), `bvm_sandbox.h`, `deploy/helm/bastion-vm`, `deploy/airgap-install.sh` |
| Exact Financial Metering | Req 10.2 | N/A | CC7.2 | Art. 12 | GOVERN 1.4 | N/A | `bvm_decimal.h` (128-bit micro-USD), `bvm_metering.h` |