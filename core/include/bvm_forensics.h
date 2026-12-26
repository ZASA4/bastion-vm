#ifndef BVM_FORENSICS_H
#define BVM_FORENSICS_H

#include "bvm_abi.h"
#include "bvm_mldsa.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_FR_RING_CAP       64u
#define BVM_FR_CONTAIN_QUAR   (1u << 0)
#define BVM_FR_CONTAIN_CAPS   (1u << 1)
#define BVM_FR_CONTAIN_KILL   (1u << 2)
#define BVM_FR_CONTAIN_SEAL   (1u << 3)
#define BVM_FR_CONTAIN_ALERT  (1u << 4)
#define BVM_FR_CONTAIN_ALL    0x1fu

typedef struct bvm_flight_event_s {
  uint64_t seq;
  uint64_t ts_ms;
  uint32_t taint_level;
  uint32_t mtl_violation;
  uint8_t policy_hash[32];
  uint8_t payload_hash[32];
  char spiffe_id[96];
  char reason[48];
} bvm_flight_event_t;

typedef struct bvm_forensic_bundle_s {
  uint32_t event_count;
  uint32_t contain_mask;
  uint8_t iv[12];
  uint8_t tag[16];
  uint8_t hybrid_sig[BVM_HYBRID_SIG_BYTES];
  uint32_t ct_len;
  uint8_t ct[BVM_FR_RING_CAP * sizeof(bvm_flight_event_t)];
  char cef_alert[256];
} bvm_forensic_bundle_t;

typedef struct bvm_flight_recorder bvm_flight_recorder_t;

BVM_API bvm_flight_recorder_t* bvm_fr_create(const uint8_t enc_key[32],
                                             const uint8_t hybrid_sk[BVM_HYBRID_SIG_SK_BYTES]);
BVM_API void bvm_fr_destroy(bvm_flight_recorder_t* fr);

BVM_API int32_t bvm_fr_record(bvm_flight_recorder_t* fr,
                              uint64_t ts_ms, uint32_t taint_level, uint32_t mtl_violation,
                              const uint8_t policy_hash[32], const uint8_t* payload, size_t payload_len,
                              const char* spiffe_id, const char* reason);

/* Atomic containment playbook: Quarantine + Revoke Caps + Kill-Switch + Seal + CEF Alert. */
BVM_API int32_t bvm_fr_contain_and_seal(bvm_flight_recorder_t* fr,
                                        const char* tenant_id,
                                        const char* incident_reason,
                                        bvm_forensic_bundle_t* out_bundle);

/* Verify Hybrid Ed25519+ML-DSA-65 signature and decrypt forensic bundle. */
BVM_API int32_t bvm_fr_verify_and_open(const uint8_t enc_key[32],
                                       const uint8_t hybrid_pk[BVM_HYBRID_SIG_PK_BYTES],
                                       const char* tenant_id,
                                       const bvm_forensic_bundle_t* bundle,
                                       bvm_flight_event_t* out_events,
                                       size_t max_events,
                                       uint32_t* out_count);

BVM_API int bvm_fr_tenant_quarantined(const bvm_flight_recorder_t* fr, const char* tenant_id);

#ifdef __cplusplus
}
#endif

#endif /* BVM_FORENSICS_H */
