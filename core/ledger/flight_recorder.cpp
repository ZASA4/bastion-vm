#include "bvm_forensics.h"
#include "bvm_aes_gcm.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_set>

struct bvm_flight_recorder {
  mutable std::mutex mu;
  uint8_t enc_key[32]{};
  uint8_t hybrid_sk[BVM_HYBRID_SIG_SK_BYTES]{};
  bvm_flight_event_t ring[BVM_FR_RING_CAP]{};
  uint64_t next_seq = 1;
  uint32_t count = 0;
  std::unordered_set<std::string> quarantined;
  ~bvm_flight_recorder() {
    bvm_secure_zero(enc_key, 32);
    bvm_secure_zero(hybrid_sk, sizeof(hybrid_sk));
  }
};

namespace {

std::string bundle_aad(const char* tenant_id, uint32_t ev_count, uint32_t mask) {
  char buf[160]{};
  std::snprintf(buf, sizeof(buf), "BVM_FR_V1|%s|%u|%u", tenant_id ? tenant_id : "", ev_count, mask);
  return std::string(buf);
}

void compute_bundle_digest(const bvm_forensic_bundle_t* b, const std::string& aad, uint8_t out[32]) {
  // Hash AAD + IV + Tag + CT
  const size_t total = aad.size() + 12u + 16u + b->ct_len;
  std::string msg;
  msg.reserve(total);
  msg += aad;
  msg.append(reinterpret_cast<const char*>(b->iv), 12);
  msg.append(reinterpret_cast<const char*>(b->tag), 16);
  if (b->ct_len > 0) msg.append(reinterpret_cast<const char*>(b->ct), b->ct_len);
  bvm_sha256(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), out);
}

}  // namespace

extern "C" {

BVM_API bvm_flight_recorder_t* bvm_fr_create(const uint8_t enc_key[32],
                                             const uint8_t hybrid_sk[BVM_HYBRID_SIG_SK_BYTES]) {
  if (!enc_key || !hybrid_sk) return nullptr;
  auto* fr = new bvm_flight_recorder();
  std::memcpy(fr->enc_key, enc_key, 32);
  std::memcpy(fr->hybrid_sk, hybrid_sk, BVM_HYBRID_SIG_SK_BYTES);
  return fr;
}

BVM_API void bvm_fr_destroy(bvm_flight_recorder_t* fr) { delete fr; }

BVM_API int32_t bvm_fr_record(bvm_flight_recorder_t* fr,
                              uint64_t ts_ms, uint32_t taint_level, uint32_t mtl_violation,
                              const uint8_t policy_hash[32], const uint8_t* payload, size_t payload_len,
                              const char* spiffe_id, const char* reason) {
  if (!fr || !policy_hash || (payload_len > 0 && !payload)) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(fr->mu);
  const size_t slot = static_cast<size_t>((fr->next_seq - 1u) % BVM_FR_RING_CAP);
  bvm_flight_event_t& ev = fr->ring[slot];
  std::memset(&ev, 0, sizeof(ev));
  ev.seq = fr->next_seq++;
  ev.ts_ms = ts_ms;
  ev.taint_level = taint_level;
  ev.mtl_violation = mtl_violation;
  std::memcpy(ev.policy_hash, policy_hash, 32);
  bvm_sha256(payload, payload_len, ev.payload_hash);
  if (spiffe_id) std::strncpy(ev.spiffe_id, spiffe_id, sizeof(ev.spiffe_id) - 1u);
  if (reason) std::strncpy(ev.reason, reason, sizeof(ev.reason) - 1u);
  if (fr->count < BVM_FR_RING_CAP) ++fr->count;
  return BVM_OK;
}

BVM_API int32_t bvm_fr_contain_and_seal(bvm_flight_recorder_t* fr,
                                        const char* tenant_id,
                                        const char* incident_reason,
                                        bvm_forensic_bundle_t* out_bundle) {
  if (!fr || !tenant_id || !out_bundle) return BVM_ERR_INVALID_ARG;
  std::memset(out_bundle, 0, sizeof(*out_bundle));
  std::lock_guard<std::mutex> lk(fr->mu);

  // Atomic 5-step containment playbook
  fr->quarantined.insert(tenant_id);
  out_bundle->contain_mask = BVM_FR_CONTAIN_ALL;
  out_bundle->event_count = fr->count;
  const uint32_t pt_len = fr->count * static_cast<uint32_t>(sizeof(bvm_flight_event_t));
  out_bundle->ct_len = pt_len;

  if (bvm_random_bytes(out_bundle->iv, 12) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  const std::string aad = bundle_aad(tenant_id, out_bundle->event_count, out_bundle->contain_mask);
  const int32_t rc = bvm_aes256_gcm_encrypt(
      fr->enc_key, out_bundle->iv,
      reinterpret_cast<const uint8_t*>(aad.data()), aad.size(),
      reinterpret_cast<const uint8_t*>(fr->ring), pt_len,
      out_bundle->ct, out_bundle->tag);
  if (rc != BVM_OK) return rc;

  uint8_t digest[32]{};
  compute_bundle_digest(out_bundle, aad, digest);
  if (bvm_hybrid_sig_sign(digest, 32, fr->hybrid_sk, out_bundle->hybrid_sig) != BVM_OK) {
    return BVM_ERR_CRYPTO_FAIL;
  }
  std::snprintf(out_bundle->cef_alert, sizeof(out_bundle->cef_alert),
                "CEF:0|BastionVM|Kernel|1.0.0|CONTAIN|Incident|10|tenant=%.48s reason=%.64s events=%u",
                tenant_id, incident_reason ? incident_reason : "exfil", out_bundle->event_count);
  return BVM_OK;
}

BVM_API int32_t bvm_fr_verify_and_open(const uint8_t enc_key[32],
                                       const uint8_t hybrid_pk[BVM_HYBRID_SIG_PK_BYTES],
                                       const char* tenant_id,
                                       const bvm_forensic_bundle_t* bundle,
                                       bvm_flight_event_t* out_events,
                                       size_t max_events,
                                       uint32_t* out_count) {
  if (!enc_key || !hybrid_pk || !tenant_id || !bundle || !out_count) return BVM_ERR_INVALID_ARG;
  if (bundle->event_count > BVM_FR_RING_CAP ||
      bundle->ct_len != bundle->event_count * sizeof(bvm_flight_event_t)) {
    return BVM_ERR_TAMPERED;
  }
  const std::string aad = bundle_aad(tenant_id, bundle->event_count, bundle->contain_mask);
  uint8_t digest[32]{};
  compute_bundle_digest(bundle, aad, digest);
  if (bvm_hybrid_sig_verify(digest, 32, hybrid_pk, bundle->hybrid_sig) != BVM_OK) {
    return BVM_ERR_AUTH_FAIL;
  }
  bvm_flight_event_t tmp[BVM_FR_RING_CAP]{};
  const int32_t rc = bvm_aes256_gcm_decrypt(
      enc_key, bundle->iv,
      reinterpret_cast<const uint8_t*>(aad.data()), aad.size(),
      bundle->ct, bundle->ct_len, bundle->tag,
      reinterpret_cast<uint8_t*>(tmp));
  if (rc != BVM_OK) return rc;
  *out_count = bundle->event_count;
  const size_t copy_n = bundle->event_count < max_events ? bundle->event_count : max_events;
  if (copy_n > 0 && out_events) std::memcpy(out_events, tmp, copy_n * sizeof(bvm_flight_event_t));
  return BVM_OK;
}

BVM_API int bvm_fr_tenant_quarantined(const bvm_flight_recorder_t* fr, const char* tenant_id) {
  if (!fr || !tenant_id) return 0;
  std::lock_guard<std::mutex> lk(fr->mu);
  return fr->quarantined.count(tenant_id) > 0 ? 1 : 0;
}

}  // extern "C"
