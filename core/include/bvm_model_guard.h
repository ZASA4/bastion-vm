#ifndef BVM_MODEL_GUARD_H
#define BVM_MODEL_GUARD_H

#include "bvm_abi.h"
#include "bvm_mldsa.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_MODEL_FMT_UNKNOWN     0u
#define BVM_MODEL_FMT_PICKLE      1u
#define BVM_MODEL_FMT_SAFETENSORS 2u
#define BVM_MODEL_FMT_GGUF        3u

typedef struct bvm_model_scan_result_s {
  uint8_t blocked;
  uint32_t format;
  uint32_t opcodes_scanned;
  char dangerous_symbol[64];
  char reason[96];
} bvm_model_scan_result_t;

typedef struct bvm_slsa_provenance_s {
  uint8_t artifact_sha256[32];
  char builder_spiffe[128];
  char source_commit[64];
  uint8_t hybrid_sig[BVM_HYBRID_SIG_BYTES];
} bvm_slsa_provenance_t;

/* Static Python Pickle opcode analyzer (protocols 0-5) blocking dangerous imports/calls. */
BVM_API int32_t bvm_model_scan_pickle(const uint8_t* data, size_t len,
                                      bvm_model_scan_result_t* out);

/* Safetensors header bounds & non-overlapping tensor offset validator. */
BVM_API int32_t bvm_model_scan_safetensors(const uint8_t* data, size_t len,
                                           bvm_model_scan_result_t* out);

/* GGUF v3 header & Jinja2 chat_template SSTI scanner. */
BVM_API int32_t bvm_model_scan_gguf(const uint8_t* data, size_t len,
                                    bvm_model_scan_result_t* out);

/* SLSA v1 / in-toto provenance signed with Hybrid Ed25519 + ML-DSA-65. */
BVM_API int32_t bvm_slsa_sign_provenance(const uint8_t artifact_sha256[32],
                                         const char* builder_spiffe,
                                         const char* source_commit,
                                         const uint8_t hybrid_sk[BVM_HYBRID_SIG_SK_BYTES],
                                         const uint8_t pq_rnd[32],
                                         bvm_slsa_provenance_t* out_prov);

BVM_API int32_t bvm_slsa_verify_provenance(const bvm_slsa_provenance_t* prov,
                                           const uint8_t expected_artifact_sha256[32],
                                           const char* expected_spiffe_domain,
                                           const uint8_t hybrid_pk[BVM_HYBRID_SIG_PK_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* BVM_MODEL_GUARD_H */
