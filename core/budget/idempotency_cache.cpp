#include "bvm_cache.h"
#include "bvm_crypto.h"
#include "bvm_kms.h"

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct IdempEntry {
  uint8_t payload_sha256[32]{};
  uint64_t expiry_epoch = 0;
  uint8_t verdict = 0;
};

struct RespEntry {
  uint8_t nonce[12]{};
  uint8_t tag[16]{};
  uint64_t expiry_epoch = 0;
  std::vector<uint8_t> ct;
};

struct bvm_cache {
  mutable std::mutex mu;
  uint8_t master_key[32]{};
  uint8_t policy_hash[32]{};
  std::unordered_map<std::string, IdempEntry> idemp;
  std::unordered_map<std::string, RespEntry> resp;
  std::atomic<uint64_t> hits{0};
  std::atomic<uint64_t> misses{0};
};

namespace {

std::string make_idemp_slot(const char* tenant, const char* key) {
  return std::string(tenant) + "\x1f" + std::string(key);
}

std::string hex32(const uint8_t h[32]) {
  static const char H[] = "0123456789abcdef";
  std::string out(64, '0');
  for (int i = 0; i < 32; ++i) {
    out[i * 2] = H[(h[i] >> 4) & 0xf];
    out[i * 2 + 1] = H[h[i] & 0xf];
  }
  return out;
}

void derive_tenant_key(const uint8_t master[32], const char* tenant, uint8_t out[32]) {
  const std::string info = std::string("bvm-cache-tenant:") + tenant;
  uint8_t prk[32]{};
  bvm_hkdf_extract(nullptr, 0, master, 32, prk);
  bvm_hkdf_expand(prk, reinterpret_cast<const uint8_t*>(info.data()), info.size(), out, 32);
  bvm_secure_zero(prk, sizeof(prk));
}

std::vector<uint8_t> make_aad(const char* tenant, const uint8_t prompt_hash[32],
                              const uint8_t policy_hash[32]) {
  const size_t tlen = std::strlen(tenant);
  std::vector<uint8_t> aad;
  aad.reserve(tlen + 64u);
  aad.insert(aad.end(), reinterpret_cast<const uint8_t*>(tenant),
             reinterpret_cast<const uint8_t*>(tenant) + tlen);
  aad.insert(aad.end(), prompt_hash, prompt_hash + 32);
  aad.insert(aad.end(), policy_hash, policy_hash + 32);
  return aad;
}

}  // namespace

extern "C" {

BVM_API bvm_cache_t* bvm_cache_create(const uint8_t master_key[32],
                                      const uint8_t policy_hash[32]) {
  if (master_key == nullptr || policy_hash == nullptr) return nullptr;
  auto* c = new bvm_cache();
  std::memcpy(c->master_key, master_key, 32);
  std::memcpy(c->policy_hash, policy_hash, 32);
  return c;
}

BVM_API void bvm_cache_destroy(bvm_cache_t* cache) {
  if (cache == nullptr) return;
  bvm_secure_zero(cache->master_key, sizeof(cache->master_key));
  for (auto& kv : cache->resp) {
    if (!kv.second.ct.empty()) bvm_secure_zero(kv.second.ct.data(), kv.second.ct.size());
  }
  delete cache;
}

BVM_API int32_t bvm_cache_set_policy_hash(bvm_cache_t* cache,
                                          const uint8_t policy_hash[32]) {
  if (cache == nullptr || policy_hash == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(cache->mu);
  if (bvm_ct_equal(cache->policy_hash, policy_hash, 32) == 0) {
    std::memcpy(cache->policy_hash, policy_hash, 32);
    for (auto& kv : cache->resp) {
      if (!kv.second.ct.empty()) bvm_secure_zero(kv.second.ct.data(), kv.second.ct.size());
    }
    cache->resp.clear();
  }
  return BVM_OK;
}

BVM_API int32_t bvm_idemp_check(bvm_cache_t* cache,
                                const char* tenant_id,
                                const char* idempotency_key,
                                const uint8_t* payload, size_t payload_len,
                                uint64_t now_epoch,
                                uint8_t* out_state,
                                uint8_t* out_verdict) {
  if (cache == nullptr || tenant_id == nullptr || idempotency_key == nullptr ||
      out_state == nullptr || (payload_len > 0 && payload == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  uint8_t p_hash[32]{};
  bvm_sha256(payload, payload_len, p_hash);
  const std::string slot = make_idemp_slot(tenant_id, idempotency_key);
  std::lock_guard<std::mutex> lk(cache->mu);
  auto it = cache->idemp.find(slot);
  if (it == cache->idemp.end() || it->second.expiry_epoch <= now_epoch) {
    *out_state = BVM_IDEMP_NEW;
    if (out_verdict != nullptr) *out_verdict = 0;
    return BVM_OK;
  }
  if (bvm_ct_equal(it->second.payload_sha256, p_hash, 32) == 1) {
    *out_state = BVM_IDEMP_DUPLICATE;
    if (out_verdict != nullptr) *out_verdict = it->second.verdict;
    return BVM_OK;
  }
  *out_state = BVM_IDEMP_CONFLICT;
  return BVM_ERR_REPLAY_CONFLICT;
}

BVM_API int32_t bvm_idemp_commit(bvm_cache_t* cache,
                                 const char* tenant_id,
                                 const char* idempotency_key,
                                 const uint8_t* payload, size_t payload_len,
                                 uint64_t now_epoch, uint64_t ttl_sec,
                                 uint8_t verdict) {
  if (cache == nullptr || tenant_id == nullptr || idempotency_key == nullptr ||
      (payload_len > 0 && payload == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  IdempEntry ent;
  bvm_sha256(payload, payload_len, ent.payload_sha256);
  ent.expiry_epoch = now_epoch + ttl_sec;
  ent.verdict = verdict;
  const std::string slot = make_idemp_slot(tenant_id, idempotency_key);
  std::lock_guard<std::mutex> lk(cache->mu);
  cache->idemp[slot] = ent;
  return BVM_OK;
}

BVM_API int32_t bvm_resp_cache_put(bvm_cache_t* cache,
                                   const char* tenant_id,
                                   const uint8_t* prompt, size_t prompt_len,
                                   const uint8_t* response, size_t resp_len,
                                   uint64_t now_epoch, uint64_t ttl_sec) {
  if (cache == nullptr || tenant_id == nullptr || (prompt_len > 0 && prompt == nullptr) ||
      (resp_len > 0 && response == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  uint8_t ph[32]{}, tkey[32]{};
  bvm_sha256(prompt, prompt_len, ph);
  derive_tenant_key(cache->master_key, tenant_id, tkey);

  std::lock_guard<std::mutex> lk(cache->mu);
  const auto aad = make_aad(tenant_id, ph, cache->policy_hash);
  RespEntry ent;
  ent.expiry_epoch = now_epoch + ttl_sec;
  bvm_random_bytes(ent.nonce, sizeof(ent.nonce));
  ent.ct.resize(resp_len);
  const int32_t st = bvm_aead_encrypt(tkey, ent.nonce, aad.data(), aad.size(),
                                      response, resp_len, ent.ct.data(), ent.tag);
  bvm_secure_zero(tkey, sizeof(tkey));
  if (st != BVM_OK) return st;
  const std::string slot = std::string(tenant_id) + ":" + hex32(ph);
  cache->resp[slot] = std::move(ent);
  return BVM_OK;
}

BVM_API int32_t bvm_resp_cache_get(bvm_cache_t* cache,
                                   const char* tenant_id,
                                   const uint8_t* prompt, size_t prompt_len,
                                   uint64_t now_epoch,
                                   uint8_t* out_resp, size_t resp_cap,
                                   size_t* out_len) {
  if (cache == nullptr || tenant_id == nullptr || out_len == nullptr ||
      (prompt_len > 0 && prompt == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  *out_len = 0;
  uint8_t ph[32]{}, tkey[32]{};
  bvm_sha256(prompt, prompt_len, ph);
  derive_tenant_key(cache->master_key, tenant_id, tkey);
  const std::string slot = std::string(tenant_id) + ":" + hex32(ph);

  std::lock_guard<std::mutex> lk(cache->mu);
  auto it = cache->resp.find(slot);
  if (it == cache->resp.end() || it->second.expiry_epoch <= now_epoch) {
    bvm_secure_zero(tkey, sizeof(tkey));
    cache->misses.fetch_add(1, std::memory_order_relaxed);
    return BVM_ERR_NOT_FOUND;
  }
  if (it->second.ct.size() > resp_cap) {
    bvm_secure_zero(tkey, sizeof(tkey));
    *out_len = it->second.ct.size();
    return BVM_ERR_BUFFER_TOO_SMALL;
  }
  const auto aad = make_aad(tenant_id, ph, cache->policy_hash);
  const int32_t st = bvm_aead_decrypt(tkey, it->second.nonce, aad.data(), aad.size(),
                                      it->second.ct.data(), it->second.ct.size(),
                                      it->second.tag, out_resp);
  bvm_secure_zero(tkey, sizeof(tkey));
  if (st != BVM_OK) {
    cache->misses.fetch_add(1, std::memory_order_relaxed);
    return st;
  }
  *out_len = it->second.ct.size();
  cache->hits.fetch_add(1, std::memory_order_relaxed);
  return BVM_OK;
}

BVM_API uint64_t bvm_resp_cache_hits(const bvm_cache_t* cache) {
  return cache ? cache->hits.load(std::memory_order_relaxed) : 0;
}
BVM_API uint64_t bvm_resp_cache_misses(const bvm_cache_t* cache) {
  return cache ? cache->misses.load(std::memory_order_relaxed) : 0;
}

}  // extern "C"
