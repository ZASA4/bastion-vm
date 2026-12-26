#include "bvm_kms.h"
#include "bvm_crypto.h"
#include "bvm_enclave_mem.h"

#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct KeySlot {
  uint8_t pk[32]{};
  uint8_t sk[64]{};
  bool revoked = false;
  bool has_sk = false;
};

struct bvm_kms {
  mutable std::mutex mu;
  bool initialized = false;
  bool sealed = true;
  uint8_t threshold = 0;
  bvm_enclave_buf_t root_enc{};
  std::vector<bvm_shamir_share_t> pending_shares;
  std::string active_kid;
  std::unordered_map<std::string, KeySlot> keys;
  std::unordered_set<std::string> krl;

  uint8_t* root_ptr() { return static_cast<uint8_t*>(root_enc.ptr); }
  const uint8_t* root_ptr() const { return static_cast<const uint8_t*>(root_enc.ptr); }
  void ensure_root_buf() {
    if (root_enc.ptr == nullptr) bvm_enclave_alloc(32, &root_enc);
  }
  ~bvm_kms() { bvm_enclave_free(&root_enc); }
};

namespace {

void derive_keypair(const uint8_t root_key[32], const std::string& kid, KeySlot& slot) {
  const std::string info = "bvm-kms-ed25519:" + kid;
  uint8_t prk[32]{}, seed[32]{};
  bvm_hkdf_extract(nullptr, 0, root_key, 32, prk);
  bvm_hkdf_expand(prk, reinterpret_cast<const uint8_t*>(info.data()), info.size(), seed, 32);
  bvm_ed25519_keypair(seed, slot.pk, slot.sk);
  slot.has_sk = true;
  bvm_secure_zero(prk, sizeof(prk));
  bvm_secure_zero(seed, sizeof(seed));
}

void wipe_shares(std::vector<bvm_shamir_share_t>& shares) {
  for (auto& sh : shares) bvm_secure_zero(&sh, sizeof(sh));
  shares.clear();
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_hkdf_extract(const uint8_t* salt, size_t salt_len,
                                 const uint8_t* ikm, size_t ikm_len,
                                 uint8_t prk[32]) {
  if (prk == nullptr || (ikm_len > 0 && ikm == nullptr) || (salt_len > 0 && salt == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  uint8_t zero_salt[32]{};
  const uint8_t* s_ptr = (salt == nullptr || salt_len == 0) ? zero_salt : salt;
  const size_t s_len = (salt == nullptr || salt_len == 0) ? 32u : salt_len;
  return bvm_hmac_sha256(s_ptr, s_len, ikm, ikm_len, prk);
}

BVM_API int32_t bvm_hkdf_expand(const uint8_t prk[32],
                                const uint8_t* info, size_t info_len,
                                uint8_t* okm, size_t okm_len) {
  if (prk == nullptr || (info_len > 0 && info == nullptr) || (okm_len > 0 && okm == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  if (okm_len > 255u * 32u) return BVM_ERR_INVALID_ARG;
  if (okm_len == 0) return BVM_OK;
  uint8_t t[32]{};
  size_t t_len = 0;
  size_t out_off = 0;
  uint8_t counter = 1;
  std::vector<uint8_t> buf;
  buf.reserve(32u + info_len + 1u);
  while (out_off < okm_len) {
    buf.clear();
    if (t_len > 0) buf.insert(buf.end(), t, t + t_len);
    if (info_len > 0) buf.insert(buf.end(), info, info + info_len);
    buf.push_back(counter++);
    bvm_hmac_sha256(prk, 32, buf.data(), buf.size(), t);
    t_len = 32;
    const size_t take = (okm_len - out_off) < 32u ? (okm_len - out_off) : 32u;
    std::memcpy(okm + out_off, t, take);
    out_off += take;
  }
  bvm_secure_zero(t, sizeof(t));
  if (!buf.empty()) bvm_secure_zero(buf.data(), buf.size());
  return BVM_OK;
}

BVM_API bvm_kms_t* bvm_kms_create(void) { return new bvm_kms(); }

BVM_API void bvm_kms_destroy(bvm_kms_t* kms) {
  if (kms == nullptr) return;
  bvm_kms_seal(kms);
  delete kms;
}

BVM_API int32_t bvm_kms_init_shamir(bvm_kms_t* kms, const uint8_t root_secret[32],
                                    uint8_t threshold, uint8_t total_shares,
                                    const uint8_t rng_seed[32],
                                    bvm_shamir_share_t* out_shares) {
  if (kms == nullptr || root_secret == nullptr || rng_seed == nullptr || out_shares == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  const int32_t st = bvm_shamir_split(root_secret, threshold, total_shares, rng_seed, out_shares);
  if (st != BVM_OK) return st;
  std::lock_guard<std::mutex> lk(kms->mu);
  kms->ensure_root_buf();
  std::memcpy(kms->root_ptr(), root_secret, 32);
  kms->threshold = threshold;
  kms->initialized = true;
  kms->sealed = false;
  wipe_shares(kms->pending_shares);
  kms->keys.clear();
  kms->krl.clear();
  kms->active_kid = "v1";
  KeySlot slot;
  derive_keypair(kms->root_ptr(), kms->active_kid, slot);
  kms->keys.emplace(kms->active_kid, slot);
  return BVM_OK;
}

BVM_API int bvm_kms_is_sealed(const bvm_kms_t* kms) {
  if (kms == nullptr) return 1;
  std::lock_guard<std::mutex> lk(kms->mu);
  return kms->sealed ? 1 : 0;
}

BVM_API int32_t bvm_kms_seal(bvm_kms_t* kms) {
  if (kms == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(kms->mu);
  if (kms->root_ptr() != nullptr) bvm_secure_zero(kms->root_ptr(), 32);
  for (auto& kv : kms->keys) {
    bvm_secure_zero(kv.second.sk, sizeof(kv.second.sk));
    kv.second.has_sk = false;
  }
  wipe_shares(kms->pending_shares);
  kms->sealed = true;
  return BVM_OK;
}

BVM_API int32_t bvm_kms_unseal_share(bvm_kms_t* kms, const bvm_shamir_share_t* share) {
  if (kms == nullptr || share == nullptr || share->index == 0) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(kms->mu);
  if (!kms->initialized) return BVM_ERR_INVALID_ARG;
  if (!kms->sealed) return BVM_OK;
  for (const auto& s : kms->pending_shares) {
    if (s.index == share->index) return BVM_ERR_INVALID_ARG;
  }
  kms->pending_shares.push_back(*share);
  if (kms->pending_shares.size() < kms->threshold) return BVM_ERR_REQUIRE_APPROVAL;
  uint8_t recovered[32]{};
  const int32_t st = bvm_shamir_combine(kms->pending_shares.data(),
                                        static_cast<uint8_t>(kms->pending_shares.size()),
                                        recovered);
  wipe_shares(kms->pending_shares);
  if (st != BVM_OK) return st;
  kms->ensure_root_buf();
  std::memcpy(kms->root_ptr(), recovered, 32);
  bvm_secure_zero(recovered, sizeof(recovered));
  kms->sealed = false;
  for (auto& kv : kms->keys) {
    if (!kv.second.revoked) derive_keypair(kms->root_ptr(), kv.first, kv.second);
  }
  return BVM_OK;
}

BVM_API int32_t bvm_kms_rotate(bvm_kms_t* kms, const char* kid) {
  if (kms == nullptr || kid == nullptr || kid[0] == '\0' || std::strlen(kid) >= BVM_KMS_KID_LEN) {
    return BVM_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lk(kms->mu);
  if (kms->sealed) return BVM_ERR_SEALED;
  if (kms->krl.count(kid) > 0) return BVM_ERR_REVOKED;
  KeySlot slot;
  derive_keypair(kms->root_ptr(), kid, slot);
  kms->keys[kid] = slot;
  kms->active_kid = kid;
  return BVM_OK;
}

BVM_API int32_t bvm_kms_revoke(bvm_kms_t* kms, const char* kid) {
  if (kms == nullptr || kid == nullptr || kid[0] == '\0') return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(kms->mu);
  kms->krl.insert(kid);
  auto it = kms->keys.find(kid);
  if (it != kms->keys.end()) {
    it->second.revoked = true;
    bvm_secure_zero(it->second.sk, sizeof(it->second.sk));
    it->second.has_sk = false;
  }
  return BVM_OK;
}

BVM_API int32_t bvm_kms_active_kid(const bvm_kms_t* kms, char out_kid[BVM_KMS_KID_LEN]) {
  if (kms == nullptr || out_kid == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(kms->mu);
  std::memset(out_kid, 0, BVM_KMS_KID_LEN);
  if (!kms->active_kid.empty()) std::memcpy(out_kid, kms->active_kid.data(), kms->active_kid.size());
  return BVM_OK;
}

BVM_API int32_t bvm_kms_derive_key(const bvm_kms_t* kms,
                                   const uint8_t* info, size_t info_len,
                                   uint8_t out_key[32]) {
  if (kms == nullptr || out_key == nullptr || (info_len > 0 && info == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lk(kms->mu);
  if (kms->sealed) return BVM_ERR_SEALED;
  uint8_t prk[32]{};
  bvm_hkdf_extract(nullptr, 0, kms->root_ptr(), 32, prk);
  const int32_t st = bvm_hkdf_expand(prk, info, info_len, out_key, 32);
  bvm_secure_zero(prk, sizeof(prk));
  return st;
}

BVM_API int32_t bvm_kms_sign(const bvm_kms_t* kms, const uint8_t* msg, size_t msg_len,
                             char out_kid[BVM_KMS_KID_LEN], uint8_t out_sig[64]) {
  if (kms == nullptr || out_kid == nullptr || out_sig == nullptr || (msg_len > 0 && msg == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lk(kms->mu);
  if (kms->sealed) return BVM_ERR_SEALED;
  if (kms->krl.count(kms->active_kid) > 0) return BVM_ERR_REVOKED;
  auto it = kms->keys.find(kms->active_kid);
  if (it == kms->keys.end() || !it->second.has_sk) return BVM_ERR_NOT_FOUND;
  std::memset(out_kid, 0, BVM_KMS_KID_LEN);
  std::memcpy(out_kid, kms->active_kid.data(), kms->active_kid.size());
  return bvm_ed25519_sign(msg, msg_len, it->second.sk, out_sig);
}

BVM_API int32_t bvm_kms_verify(const bvm_kms_t* kms, const char* kid,
                               const uint8_t* msg, size_t msg_len,
                               const uint8_t sig[64]) {
  if (kms == nullptr || kid == nullptr || sig == nullptr || (msg_len > 0 && msg == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lk(kms->mu);
  if (kms->sealed) return BVM_ERR_SEALED;
  if (kms->krl.count(kid) > 0) return BVM_ERR_REVOKED;
  auto it = kms->keys.find(kid);
  if (it == kms->keys.end()) return BVM_ERR_NOT_FOUND;
  return bvm_ed25519_verify(msg, msg_len, it->second.pk, sig);
}

}  // extern "C"
