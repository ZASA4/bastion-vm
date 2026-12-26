#include "bvm_vault.h"
#include "bvm_crypto.h"
#include "bvm_enclave_mem.h"

#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct VaultEntry {
  uint8_t nonce[12]{};
  uint8_t tag[16]{};
  std::vector<uint8_t> ct;
};

struct bvm_vault {
  mutable std::mutex mu;
  bvm_enclave_buf_t key_enc{};
  std::string session_id;
  uint64_t seq = 0;
  std::unordered_map<std::string, VaultEntry> entries;
  uint8_t* key_ptr() { return static_cast<uint8_t*>(key_enc.ptr); }
  const uint8_t* key_ptr() const { return static_cast<const uint8_t*>(key_enc.ptr); }
};

extern "C" {

BVM_API bvm_vault_t* bvm_vault_create(const uint8_t master_key[32],
                                      const char* session_id) {
  if (master_key == nullptr || session_id == nullptr) return nullptr;
  auto* v = new bvm_vault();
  if (bvm_enclave_alloc(32, &v->key_enc) != BVM_OK) { delete v; return nullptr; }
  v->session_id = session_id;
  // Derive session-isolated key via HMAC-SHA256(master_key, session_id).
  bvm_hmac_sha256(master_key, 32,
                  reinterpret_cast<const uint8_t*>(session_id),
                  std::strlen(session_id),
                  v->key_ptr());
  return v;
}

BVM_API void bvm_vault_destroy(bvm_vault_t* vault) {
  if (vault == nullptr) return;
  bvm_enclave_free(&vault->key_enc);
  for (auto& kv : vault->entries) {
    if (!kv.second.ct.empty()) bvm_secure_zero(kv.second.ct.data(), kv.second.ct.size());
    bvm_secure_zero(kv.second.nonce, sizeof(kv.second.nonce));
    bvm_secure_zero(kv.second.tag, sizeof(kv.second.tag));
  }
  delete vault;
}

BVM_API int32_t bvm_vault_redact(bvm_vault_t* vault,
                                 const char* input, size_t in_len,
                                 char* output, size_t out_cap,
                                 size_t* out_len,
                                 uint32_t* out_redacted_count) {
  if (vault == nullptr || out_len == nullptr || (in_len > 0 && input == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::vector<bvm_pii_span_t> spans(128);
  uint32_t count = 0;
  bvm_pii_scan(input, in_len, spans.data(), static_cast<uint32_t>(spans.size()), &count);
  if (count > spans.size()) {
    spans.resize(count);
    bvm_pii_scan(input, in_len, spans.data(), count, &count);
  }
  spans.resize(count);

  std::string result;
  result.reserve(in_len + count * 16);
  std::lock_guard<std::mutex> lk(vault->mu);
  size_t cursor = 0;
  for (const auto& sp : spans) {
    if (sp.offset < cursor) continue;
    result.append(input + cursor, sp.offset - cursor);
    const std::string token = "<BVM_SECRET_" + std::to_string(++vault->seq) + ">";
    VaultEntry ent;
    bvm_random_bytes(ent.nonce, sizeof(ent.nonce));
    ent.ct.resize(sp.length);
    const uint8_t* aad = reinterpret_cast<const uint8_t*>(token.data());
    bvm_aead_encrypt(vault->key_ptr(), ent.nonce, aad, token.size(),
                     reinterpret_cast<const uint8_t*>(input + sp.offset),
                     sp.length, ent.ct.data(), ent.tag);
    vault->entries.emplace(token, std::move(ent));
    result.append(token);
    cursor = sp.offset + sp.length;
  }
  if (cursor < in_len) result.append(input + cursor, in_len - cursor);
  *out_len = result.size();
  if (out_redacted_count != nullptr) *out_redacted_count = count;
  if (result.size() > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  if (!result.empty() && output != nullptr) std::memcpy(output, result.data(), result.size());
  return BVM_OK;
}

BVM_API int32_t bvm_vault_restore(const bvm_vault_t* vault,
                                  const char* input, size_t in_len,
                                  char* output, size_t out_cap,
                                  size_t* out_len) {
  if (vault == nullptr || out_len == nullptr || (in_len > 0 && input == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::string result;
  result.reserve(in_len);
  std::lock_guard<std::mutex> lk(vault->mu);
  size_t i = 0;
  while (i < in_len) {
    if (i + 13 < in_len && std::memcmp(input + i, "<BVM_SECRET_", 12) == 0) {
      size_t end = i + 12;
      while (end < in_len && input[end] >= '0' && input[end] <= '9') ++end;
      if (end < in_len && input[end] == '>') {
        const std::string token(input + i, end - i + 1);
        auto it = vault->entries.find(token);
        if (it != vault->entries.end()) {
          std::vector<uint8_t> pt(it->second.ct.size());
          const uint8_t* aad = reinterpret_cast<const uint8_t*>(token.data());
          const int32_t st = bvm_aead_decrypt(
              vault->key_ptr(), it->second.nonce, aad, token.size(),
              it->second.ct.data(), it->second.ct.size(), it->second.tag, pt.data());
          if (st != BVM_OK) return st;
          result.append(reinterpret_cast<const char*>(pt.data()), pt.size());
          if (!pt.empty()) bvm_secure_zero(pt.data(), pt.size());
          i = end + 1;
          continue;
        }
      }
    }
    result.push_back(input[i++]);
  }
  *out_len = result.size();
  if (result.size() > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  if (!result.empty() && output != nullptr) std::memcpy(output, result.data(), result.size());
  return BVM_OK;
}

}  // extern "C"
