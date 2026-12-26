#include "bvm_deep_inspect.h"
#include "bvm_crypto.h"
#include "bvm_i18n_guard.h"
#include "bvm_vault.h"

#include <cctype>
#include <cstring>
#include <string>

namespace {

int b64v(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+' || c == '-') return 62;
  if (c == '/' || c == '_') return 63;
  return -1;
}

bool try_b64_decode(const std::string& tok, std::string& out, size_t budget) {
  if (tok.size() < 12u || tok.size() > budget * 2u) return false;
  out.clear();
  uint32_t acc = 0; int bits = 0;
  for (size_t i = 0; i < tok.size(); ++i) {
    if (tok[i] == '=') break;
    const int v = b64v(static_cast<unsigned char>(tok[i]));
    if (v < 0) return false;
    acc = (acc << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (out.size() >= budget) return false;
      out.push_back(static_cast<char>((acc >> bits) & 0xffu));
    }
  }
  if (out.size() < 6u) return false;
  size_t printable = 0;
  for (unsigned char c : out) if (c >= 0x20 && c <= 0x7e) ++printable;
  return printable * 10u >= out.size() * 8u;
}

std::string url_decode(const std::string& s, bool& changed, size_t budget) {
  std::string out; out.reserve(s.size()); changed = false;
  auto hx = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < s.size() && out.size() < budget; ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      const int hi = hx(s[i + 1]), lo = hx(s[i + 2]);
      if (hi >= 0 && lo >= 0) { out.push_back(static_cast<char>((hi << 4) | lo)); i += 2; changed = true; continue; }
    }
    out.push_back(s[i]);
  }
  return out;
}

void inspect_rec(const std::string& s, uint32_t depth, size_t& budget, bvm_deep_result_t& res) {
  if (depth > res.max_depth_seen) res.max_depth_seen = depth;
  if (depth > BVM_DEEP_MAX_DEPTH || budget == 0) { res.bomb_guarded = 1u; return; }

  // Normalize Arabic/Persian digits & homoglyphs before scanning PII
  std::string norm(s.size() * 2u + 8u, '\0'); size_t nl = 0;
  bvm_i18n_normalize(s.data(), s.size(), norm.data(), norm.size(), &nl, nullptr, nullptr);
  norm.resize(nl);

  bvm_pii_span_t spans[16]{}; uint32_t pcnt = 0;
  bvm_pii_scan(norm.data(), norm.size(), spans, 16, &pcnt);
  if (pcnt > 0) { res.secret_found = 1u; res.pii_count += pcnt; }

  if (depth == BVM_DEEP_MAX_DEPTH) {
    // Check if there are further nested markers so callers know the depth guard fired
    if (s.find("{\"") != std::string::npos || s.find("%") != std::string::npos) res.bomb_guarded = 1u;
    return;
  }

  // URL decode pass
  bool u_chg = false;
  std::string udec = url_decode(s, u_chg, budget);
  if (u_chg) {
    if (udec.size() > budget) { res.bomb_guarded = 1u; return; }
    budget -= udec.size(); ++res.decoded_layers;
    inspect_rec(udec, depth + 1u, budget, res);
  }

  // Tokenize JSON/CSV/XML/whitespace chunks and try Base64 decoding
  size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' ||
                            s[i] == '"' || s[i] == '\'' || s[i] == ',' || s[i] == ':' ||
                            s[i] == '{' || s[i] == '}' || s[i] == '[' || s[i] == ']' ||
                            s[i] == '<' || s[i] == '>')) { ++i; }
    const size_t st = i;
    while (i < s.size() && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' &&
           s[i] != '"' && s[i] != '\'' && s[i] != ',' && s[i] != ':' &&
           s[i] != '{' && s[i] != '}' && s[i] != '[' &&
           s[i] != ']' && s[i] != '<' && s[i] != '>') { ++i; }
    if (i > st && (i - st) >= 12u) {
      std::string dec;
      if (try_b64_decode(s.substr(st, i - st), dec, budget)) {
        if (dec.size() > budget) { res.bomb_guarded = 1u; return; }
        budget -= dec.size(); ++res.decoded_layers;
        inspect_rec(dec, depth + 1u, budget, res);
      }
    }
  }
}

// Zero-width binary encoding: 0 -> U+200B (E2 80 8B), 1 -> U+200C (E2 80 8C)
void encode_zw_tag(const uint8_t tag[8], std::string& out) {
  for (int i = 0; i < 64; ++i) {
    const int bit = (tag[i >> 3] >> (i & 7)) & 1;
    out.push_back(static_cast<char>(0xe2u));
    out.push_back(static_cast<char>(0x80u));
    out.push_back(static_cast<char>(bit ? 0x8cu : 0x8bu));
  }
}

void compute_wm_tag(const uint8_t key[32], const char* tenant_id, uint8_t tag[8]) {
  uint8_t mac[32]{};
  const std::string msg = std::string("BVM_WM_V1:") + (tenant_id ? tenant_id : "");
  bvm_hmac_sha256(key, 32, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), mac);
  std::memcpy(tag, mac, 8);
  bvm_secure_zero(mac, 32);
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_deep_inspect_pii(const char* input, size_t len, bvm_deep_result_t* out) {
  if (!out || (len > 0 && !input)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  if (len == 0) return BVM_OK;
  if (len > BVM_DEEP_MAX_BYTES) { out->bomb_guarded = 1u; return BVM_OK; }
  size_t budget = BVM_DEEP_MAX_BYTES;
  inspect_rec(std::string(input, len), 0u, budget, *out);
  return BVM_OK;
}

BVM_API int32_t bvm_watermark_embed(const char* text, size_t text_len, const uint8_t key[32],
    const char* tenant_id, char* out, size_t out_cap, size_t* out_len) {
  if (!key || !tenant_id || !out_len || (text_len > 0 && !text)) return BVM_ERR_INVALID_ARG;
  uint8_t tag[8]{}; compute_wm_tag(key, tenant_id, tag);
  std::string res;
  res.reserve(text_len + 64u * 3u);
  if (text_len > 0) res.append(text, text_len);
  encode_zw_tag(tag, res);
  *out_len = res.size();
  if (res.size() > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  if (out) std::memcpy(out, res.data(), res.size());
  return BVM_OK;
}

BVM_API int32_t bvm_watermark_verify(const char* text, size_t text_len, const uint8_t key[32],
    const char* expected_tenant_id, int* out_valid) {
  if (!key || !expected_tenant_id || !out_valid || (text_len > 0 && !text)) return BVM_ERR_INVALID_ARG;
  *out_valid = 0;
  uint8_t extracted[8]{}; int bits = 0;
  for (size_t i = 0; i + 2 < text_len && bits < 64; ) {
    const unsigned char b0 = static_cast<unsigned char>(text[i]);
    const unsigned char b1 = static_cast<unsigned char>(text[i + 1]);
    const unsigned char b2 = static_cast<unsigned char>(text[i + 2]);
    if (b0 == 0xe2u && b1 == 0x80u && (b2 == 0x8bu || b2 == 0x8cu)) {
      if (b2 == 0x8cu) extracted[bits >> 3] |= static_cast<uint8_t>(1u << (bits & 7));
      ++bits; i += 3;
    } else {
      ++i;
    }
  }
  if (bits != 64) return BVM_OK;
  uint8_t expected[8]{}; compute_wm_tag(key, expected_tenant_id, expected);
  *out_valid = bvm_ct_equal(extracted, expected, 8) ? 1 : 0;
  return BVM_OK;
}

}  // extern "C"
