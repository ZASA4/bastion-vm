#include "bvm_license.h"
#include "bvm_crypto.h"

#include <cstring>

namespace {

void put_u32_le(uint8_t* p, uint32_t v) {
  for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}

void put_u64_le(uint8_t* p, uint64_t v) {
  for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}

void serialize_payload(const bvm_license_payload_t& pl, uint8_t out[96]) {
  std::memset(out, 0, 96);
  put_u32_le(out + 0, pl.magic);
  put_u32_le(out + 4, pl.tier);
  put_u32_le(out + 8, pl.max_tenants);
  put_u32_le(out + 12, pl.feature_mask);
  put_u64_le(out + 16, pl.issued_epoch);
  put_u64_le(out + 24, pl.expiry_epoch);
  std::memcpy(out + 32, pl.licensee, 64);
}

uint32_t max_features_for_tier(uint32_t tier) {
  switch (tier) {
    case BVM_TIER_COMMUNITY:
      return BVM_FEAT_CORE_VM;
    case BVM_TIER_PRO:
      return BVM_FEAT_CORE_VM | BVM_FEAT_IFC_TAINT | BVM_FEAT_SHADOW_REPLAY;
    case BVM_TIER_ENTERPRISE:
      return BVM_FEAT_CORE_VM | BVM_FEAT_IFC_TAINT | BVM_FEAT_QUORUM |
             BVM_FEAT_SHADOW_REPLAY | BVM_FEAT_COMPLIANCE | BVM_FEAT_MULTI_TENANT;
    default:
      return 0;
  }
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_license_sign(const bvm_license_payload_t* payload,
                                 const uint8_t vendor_sk[64],
                                 bvm_license_key_t* out) {
  if (payload == nullptr || vendor_sk == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  if (payload->tier > BVM_TIER_ENTERPRISE) return BVM_ERR_LICENSE;
  if (payload->expiry_epoch < payload->issued_epoch) return BVM_ERR_LICENSE;
  if ((payload->feature_mask & ~max_features_for_tier(payload->tier)) != 0) {
    return BVM_ERR_LICENSE;
  }
  std::memset(out, 0, sizeof(*out));
  out->payload = *payload;
  out->payload.magic = BVM_LICENSE_MAGIC;
  std::memcpy(out->signer_pk, vendor_sk + 32, 32);
  uint8_t ser[96]{};
  serialize_payload(out->payload, ser);
  return bvm_ed25519_sign(ser, sizeof(ser), vendor_sk, out->signature);
}

BVM_API int32_t bvm_license_verify(const bvm_license_key_t* lic,
                                   const uint8_t vendor_pk[32],
                                   uint64_t now_epoch,
                                   uint32_t required_feature) {
  if (lic == nullptr || vendor_pk == nullptr) return BVM_ERR_INVALID_ARG;
  if (lic->payload.magic != BVM_LICENSE_MAGIC || lic->payload.tier > BVM_TIER_ENTERPRISE) {
    return BVM_ERR_LICENSE;
  }
  if (!bvm_ct_equal(lic->signer_pk, vendor_pk, 32)) return BVM_ERR_LICENSE;
  uint8_t ser[96]{};
  serialize_payload(lic->payload, ser);
  if (bvm_ed25519_verify(ser, sizeof(ser), vendor_pk, lic->signature) != BVM_OK) {
    return BVM_ERR_LICENSE;
  }
  if (now_epoch > lic->payload.expiry_epoch || now_epoch < lic->payload.issued_epoch) {
    return BVM_ERR_LICENSE;
  }
  if ((lic->payload.feature_mask & required_feature) != required_feature) {
    return BVM_ERR_LICENSE;
  }
  return BVM_OK;
}

BVM_API int32_t bvm_license_tier_allows_tenants(const bvm_license_key_t* lic,
                                                uint32_t requested_tenants) {
  if (lic == nullptr) return BVM_ERR_INVALID_ARG;
  return requested_tenants <= lic->payload.max_tenants ? BVM_OK : BVM_ERR_LICENSE;
}

}  // extern "C"
