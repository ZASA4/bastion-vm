#include "bvm_stream_vault.h"
#include "bvm_crypto.h"

#include <cstring>
#include <mutex>
#include <string>
#include <vector>

struct bvm_stream_vault {
  std::mutex mu;
  bvm_vault_t* vault = nullptr;
  std::string redact_buf;
  std::string restore_buf;
};

namespace {

constexpr size_t kRedactOverlap = 128u;
constexpr size_t kMaxPemHold = 4096u;
constexpr size_t kMaxPlaceholderLen = 32u;

int32_t redact_and_emit(bvm_vault_t* vault, const char* data, size_t len,
                        char* out, size_t out_cap, size_t* out_len) {
  if (len == 0) {
    *out_len = 0;
    return BVM_OK;
  }
  uint32_t rcount = 0;
  return bvm_vault_redact(vault, data, len, out, out_cap, out_len, &rcount);
}

int32_t restore_and_emit(bvm_vault_t* vault, const char* data, size_t len,
                         char* out, size_t out_cap, size_t* out_len) {
  if (len == 0) {
    *out_len = 0;
    return BVM_OK;
  }
  return bvm_vault_restore(vault, data, len, out, out_cap, out_len);
}

}  // namespace

extern "C" {

BVM_API bvm_stream_vault_t* bvm_stream_vault_create(const uint8_t master_key[32],
                                                    const char* session_id) {
  if (master_key == nullptr || session_id == nullptr) return nullptr;
  bvm_vault_t* v = bvm_vault_create(master_key, session_id);
  if (v == nullptr) return nullptr;
  auto* sv = new bvm_stream_vault();
  sv->vault = v;
  return sv;
}

BVM_API void bvm_stream_vault_destroy(bvm_stream_vault_t* sv) {
  if (sv == nullptr) return;
  if (!sv->redact_buf.empty()) bvm_secure_zero(sv->redact_buf.data(), sv->redact_buf.size());
  if (!sv->restore_buf.empty()) bvm_secure_zero(sv->restore_buf.data(), sv->restore_buf.size());
  bvm_vault_destroy(sv->vault);
  delete sv;
}

BVM_API int32_t bvm_stream_vault_redact_chunk(bvm_stream_vault_t* sv,
                                              const char* chunk, size_t chunk_len,
                                              char* out, size_t out_cap,
                                              size_t* out_len) {
  if (sv == nullptr || out_len == nullptr || (chunk_len > 0 && chunk == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lk(sv->mu);
  if (chunk_len > 0) sv->redact_buf.append(chunk, chunk_len);
  const std::string& buf = sv->redact_buf;
  if (buf.size() <= kRedactOverlap) {
    *out_len = 0;
    return BVM_OK;
  }
  size_t safe_end = buf.size() - kRedactOverlap;

  // Hold back if an unterminated PEM block header is present.
  const size_t pem_pos = buf.rfind("-----BEGIN ");
  if (pem_pos != std::string::npos) {
    const size_t end_pos = buf.find("-----END ", pem_pos);
    if (end_pos == std::string::npos && (buf.size() - pem_pos) < kMaxPemHold) {
      if (pem_pos < safe_end) safe_end = pem_pos;
    }
  }

  // Scan the full buffer so any detected secret crossing safe_end is kept whole.
  std::vector<bvm_pii_span_t> spans(128);
  uint32_t count = 0;
  bvm_pii_scan(buf.data(), buf.size(), spans.data(), static_cast<uint32_t>(spans.size()), &count);
  if (count > spans.size()) {
    spans.resize(count);
    bvm_pii_scan(buf.data(), buf.size(), spans.data(), count, &count);
  }
  for (uint32_t i = 0; i < count; ++i) {
    const size_t sp_start = spans[i].offset;
    const size_t sp_end = sp_start + spans[i].length;
    if (sp_start < safe_end && sp_end > safe_end) {
      safe_end = sp_start;
    }
  }
  if (safe_end == 0) {
    *out_len = 0;
    return BVM_OK;
  }
  const int32_t st = redact_and_emit(sv->vault, buf.data(), safe_end, out, out_cap, out_len);
  if (st == BVM_OK) {
    sv->redact_buf.erase(0, safe_end);
  }
  return st;
}

BVM_API int32_t bvm_stream_vault_redact_flush(bvm_stream_vault_t* sv,
                                              char* out, size_t out_cap,
                                              size_t* out_len) {
  if (sv == nullptr || out_len == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(sv->mu);
  const int32_t st = redact_and_emit(sv->vault, sv->redact_buf.data(), sv->redact_buf.size(),
                                     out, out_cap, out_len);
  if (st == BVM_OK && !sv->redact_buf.empty()) {
    bvm_secure_zero(sv->redact_buf.data(), sv->redact_buf.size());
    sv->redact_buf.clear();
  }
  return st;
}

BVM_API int32_t bvm_stream_vault_restore_chunk(bvm_stream_vault_t* sv,
                                               const char* chunk, size_t chunk_len,
                                               char* out, size_t out_cap,
                                               size_t* out_len) {
  if (sv == nullptr || out_len == nullptr || (chunk_len > 0 && chunk == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lk(sv->mu);
  if (chunk_len > 0) sv->restore_buf.append(chunk, chunk_len);
  const std::string& buf = sv->restore_buf;
  size_t safe_end = buf.size();
  const size_t lt = buf.rfind('<');
  if (lt != std::string::npos && (buf.size() - lt) < kMaxPlaceholderLen) {
    if (buf.find('>', lt) == std::string::npos) {
      safe_end = lt;
    }
  }
  if (safe_end == 0) {
    *out_len = 0;
    return BVM_OK;
  }
  const int32_t st = restore_and_emit(sv->vault, buf.data(), safe_end, out, out_cap, out_len);
  if (st == BVM_OK) {
    sv->restore_buf.erase(0, safe_end);
  }
  return st;
}

BVM_API int32_t bvm_stream_vault_restore_flush(bvm_stream_vault_t* sv,
                                               char* out, size_t out_cap,
                                               size_t* out_len) {
  if (sv == nullptr || out_len == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(sv->mu);
  const int32_t st = restore_and_emit(sv->vault, sv->restore_buf.data(), sv->restore_buf.size(),
                                      out, out_cap, out_len);
  if (st == BVM_OK && !sv->restore_buf.empty()) {
    bvm_secure_zero(sv->restore_buf.data(), sv->restore_buf.size());
    sv->restore_buf.clear();
  }
  return st;
}

BVM_API bvm_vault_t* bvm_stream_vault_inner(bvm_stream_vault_t* sv) {
  return sv == nullptr ? nullptr : sv->vault;
}

}  // extern "C"
