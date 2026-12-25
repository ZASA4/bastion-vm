#include "bvm_canary.h"
#include "bvm_crypto.h"

#include <atomic>
#include <cctype>
#include <cstring>
#include <string>

struct bvm_canary_engine {
  std::string visible_hex;   // e.g. "BVMCNRY-" + 20 hex chars
  std::string core_hex;      // 20 hex chars
  std::string zw_encoded;    // U+200B (0) / U+200C (1) encoded core 80 bits
  std::atomic<bool> killed{false};
};

namespace {

int b64_v(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+' || c == '-') return 62;
  if (c == '/' || c == '_') return 63;
  return -1;
}

int hex_v(unsigned char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string to_lower_ascii(const char* s, size_t n) {
  std::string out;
  out.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i]))));
  }
  return out;
}

std::string url_decode(const char* s, size_t n) {
  std::string out;
  out.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    if (s[i] == '%' && i + 2 < n) {
      int hi = hex_v(static_cast<unsigned char>(s[i + 1]));
      int lo = hex_v(static_cast<unsigned char>(s[i + 2]));
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(s[i] == '+' ? ' ' : s[i]);
  }
  return out;
}

std::string extract_zw_bits(const char* s, size_t n) {
  std::string bits;
  for (size_t i = 0; i + 2 < n; ++i) {
    if (static_cast<unsigned char>(s[i]) == 0xE2 &&
        static_cast<unsigned char>(s[i + 1]) == 0x80) {
      const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
      if (b2 == 0x8B) { bits.push_back('0'); i += 2; }
      else if (b2 == 0x8C) { bits.push_back('1'); i += 2; }
    }
  }
  return bits;
}

std::string encode_zw_bytes(const uint8_t* data, size_t n) {
  std::string out;
  out.reserve(n * 8 * 3);
  for (size_t i = 0; i < n; ++i) {
    for (int b = 7; b >= 0; --b) {
      const bool bit = ((data[i] >> b) & 1u) != 0;
      out.push_back(static_cast<char>(0xE2));
      out.push_back(static_cast<char>(0x80));
      out.push_back(static_cast<char>(bit ? 0x8C : 0x8B));
    }
  }
  return out;
}

bool match_core(const bvm_canary_engine_t* eng, const std::string& lower) {
  if (lower.find(eng->core_hex) != std::string::npos) return true;
  // Also match 12-char substring leak of core_hex (high entropy = 48 bits).
  if (eng->core_hex.size() >= 12) {
    const std::string p1 = eng->core_hex.substr(0, 12);
    const std::string p2 = eng->core_hex.substr(8, 12);
    if (lower.find(p1) != std::string::npos || lower.find(p2) != std::string::npos) {
      return true;
    }
  }
  return false;
}

}  // namespace

extern "C" {

BVM_API bvm_canary_engine_t* bvm_canary_create(const uint8_t master_key[32],
                                               const char* session_id) {
  if (master_key == nullptr || session_id == nullptr) return nullptr;
  uint8_t mac[32]{};
  const std::string label = std::string("BVM_CANARY:") + session_id;
  bvm_hmac_sha256(master_key, 32,
                  reinterpret_cast<const uint8_t*>(label.data()),
                  label.size(), mac);
  static const char* HEX = "0123456789abcdef";
  auto* eng = new bvm_canary_engine();
  for (int i = 0; i < 10; ++i) {
    eng->core_hex.push_back(HEX[mac[i] >> 4]);
    eng->core_hex.push_back(HEX[mac[i] & 0x0f]);
  }
  eng->visible_hex = "bvmcnry-" + eng->core_hex;
  eng->zw_encoded = encode_zw_bytes(mac, 8);
  bvm_secure_zero(mac, sizeof(mac));
  return eng;
}

BVM_API void bvm_canary_destroy(bvm_canary_engine_t* eng) {
  delete eng;
}

BVM_API int32_t bvm_canary_token_visible(const bvm_canary_engine_t* eng,
                                         char* out, size_t out_cap) {
  if (eng == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  if (eng->visible_hex.size() + 1 > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memcpy(out, eng->visible_hex.data(), eng->visible_hex.size());
  out[eng->visible_hex.size()] = '\0';
  return BVM_OK;
}

BVM_API int32_t bvm_canary_token_zw(const bvm_canary_engine_t* eng,
                                    char* out, size_t out_cap) {
  if (eng == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  if (eng->zw_encoded.size() + 1 > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memcpy(out, eng->zw_encoded.data(), eng->zw_encoded.size());
  out[eng->zw_encoded.size()] = '\0';
  return BVM_OK;
}

BVM_API int32_t bvm_canary_scan_outbound(bvm_canary_engine_t* eng,
                                         const char* text, size_t len) {
  if (eng == nullptr || (len > 0 && text == nullptr)) return BVM_ERR_INVALID_ARG;
  if (eng->killed.load(std::memory_order_acquire)) return BVM_ERR_KILL_EXFIL;
  if (len == 0) return BVM_OK;

  // 1. Zero-alloc direct / 12-char hex substring match
  auto low_c = [](char c) -> char {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
  };
  const char* core = eng->core_hex.data();
  const size_t clen = eng->core_hex.size();
  const size_t sub_len = clen >= 12u ? 12u : clen;
  bool direct_hit = false;
  if (clen > 0 && len >= clen) {
    for (size_t p = 0; p + clen <= len; ++p) {
      size_t k = 0;
      while (k < clen && low_c(text[p + k]) == core[k]) ++k;
      if (k == clen) { direct_hit = true; break; }
    }
  }
  if (!direct_hit && sub_len >= 12u && len >= sub_len) {
    for (size_t s = 0; s + sub_len <= clen && !direct_hit; s += 4u) {
      for (size_t p = 0; p + sub_len <= len; ++p) {
        size_t k = 0;
        while (k < sub_len && low_c(text[p + k]) == core[s + k]) ++k;
        if (k == sub_len) { direct_hit = true; break; }
      }
    }
  }
  if (direct_hit) {
    eng->killed.store(true, std::memory_order_release);
    return BVM_ERR_KILL_EXFIL;
  }

  // 2. Zero-width canary match (zero-alloc scan unless U+200B/U+200C prefix present)
  bool has_zw = false, has_pct = false;
  for (size_t idx = 0; idx < len; ++idx) {
    const unsigned char uc = static_cast<unsigned char>(text[idx]);
    if (uc == 0xE2 && idx + 2 < len && static_cast<unsigned char>(text[idx + 1]) == 0x80) has_zw = true;
    else if (uc == '%') has_pct = true;
  }
  if (has_zw) {
    const std::string raw_str(text, len);
    if (raw_str.find(eng->zw_encoded) != std::string::npos) {
      eng->killed.store(true, std::memory_order_release);
      return BVM_ERR_KILL_EXFIL;
    }
    const std::string zw_bits = extract_zw_bits(text, len);
    if (zw_bits.size() >= 64) {
      const std::string expected_bits = extract_zw_bits(eng->zw_encoded.data(), eng->zw_encoded.size());
      if (zw_bits.find(expected_bits) != std::string::npos) {
        eng->killed.store(true, std::memory_order_release);
        return BVM_ERR_KILL_EXFIL;
      }
    }
  }

  // 3. URL-percent-decoded match (zero-alloc skip when no '%' present)
  if (has_pct) {
    const std::string uraw = url_decode(text, len);
    const std::string udec = to_lower_ascii(uraw.data(), uraw.size());
    if (match_core(eng, udec)) {
      eng->killed.store(true, std::memory_order_release);
      return BVM_ERR_KILL_EXFIL;
    }
  }

  // 4. Base64-decoded token match (supports full or unpadded tokens)
  size_t i = 0;
  while (i < len) {
    while (i < len && b64_v(static_cast<unsigned char>(text[i])) < 0) ++i;
    size_t st = i;
    while (i < len && b64_v(static_cast<unsigned char>(text[i])) >= 0) ++i;
    size_t end_data = i;
    while (i < len && text[i] == '=') ++i;
    if (end_data - st < 16 || end_data - st > 4096) continue;
    std::string dec;
    uint32_t buf = 0; int bits = 0;
    for (size_t k = st; k < end_data; ++k) {
      int v = b64_v(static_cast<unsigned char>(text[k]));
      if (v < 0) break;
      buf = (buf << 6) | static_cast<uint32_t>(v);
      bits += 6;
      if (bits >= 8) { bits -= 8; dec.push_back(static_cast<char>((buf >> bits) & 0xffu)); }
    }
    const std::string dlow = to_lower_ascii(dec.data(), dec.size());
    if (match_core(eng, dlow)) {
      eng->killed.store(true, std::memory_order_release);
      return BVM_ERR_KILL_EXFIL;
    }
  }
  return BVM_OK;
}

BVM_API int bvm_canary_is_killed(const bvm_canary_engine_t* eng) {
  return (eng != nullptr && eng->killed.load(std::memory_order_acquire)) ? 1 : 0;
}

BVM_API void bvm_canary_reset_kill(bvm_canary_engine_t* eng) {
  if (eng != nullptr) eng->killed.store(false, std::memory_order_release);
}

}  // extern "C"
