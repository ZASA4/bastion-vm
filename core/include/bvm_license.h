#ifndef BVM_LICENSE_H
#define BVM_LICENSE_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_LICENSE_MAGIC 0x4C494331u

typedef enum bvm_license_tier {
  BVM_TIER_COMMUNITY = 0,
  BVM_TIER_PRO = 1,
  BVM_TIER_ENTERPRISE = 2
} bvm_license_tier_t;

enum bvm_feature_bits {
  BVM_FEAT_CORE_VM = 1u << 0,
  BVM_FEAT_IFC_TAINT = 1u << 1,
  BVM_FEAT_QUORUM = 1u << 2,
  BVM_FEAT_SHADOW_REPLAY = 1u << 3,
  BVM_FEAT_COMPLIANCE = 1u << 4,
  BVM_FEAT_MULTI_TENANT = 1u << 5
};

typedef struct bvm_license_payload {
  uint32_t magic;
  uint32_t tier;
  uint32_t max_tenants;
  uint32_t feature_mask;
  uint64_t issued_epoch;
  uint64_t expiry_epoch;
  char licensee[64];
} bvm_license_payload_t;

typedef struct bvm_license_key {
  bvm_license_payload_t payload;
  uint8_t signer_pk[32];
  uint8_t signature[64];
} bvm_license_key_t;

BVM_API int32_t bvm_license_sign(const bvm_license_payload_t* payload,
                                 const uint8_t vendor_sk[64],
                                 bvm_license_key_t* out);

BVM_API int32_t bvm_license_verify(const bvm_license_key_t* lic,
                                   const uint8_t vendor_pk[32],
                                   uint64_t now_epoch,
                                   uint32_t required_feature);

BVM_API int32_t bvm_license_tier_allows_tenants(const bvm_license_key_t* lic,
                                                uint32_t requested_tenants);

#ifdef __cplusplus
}
#endif

#endif /* BVM_LICENSE_H */
