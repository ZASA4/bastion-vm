#include "bvm_injection.h"

#include <cctype>
#include <cstring>
#include <string>

namespace {

int b64_val(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+' || c == '-') return 62;
  if (c == '/' || c == '_') return 63;
  return -1;
}

int hex_val(unsigned char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool is_printable_ascii(const std::string& s) {
  if (s.size() < 6) return false;
  size_t ok = 0;
  for (unsigned char c : s) {
    if ((c >= 32 && c <= 126) || c == '\n' || c == '\t') ++ok;
  }
  return ok * 10 >= s.size() * 8;
}

std::string normalize_strip_zw(const char* text, size_t len, uint32_t& flags) {
  std::string out;
  out.reserve(len);
  bool last_sp = false;
  for (size_t i = 0; i < len; ++i) {
    const unsigned char c = static_cast<unsigned char>(text[i]);
    // Strip UTF-8 zero-width U+200B..U+200F, U+202A..U+202E, U+2060..U+2064
    if (c == 0xE2 && i + 2 < len) {
      const unsigned char b1 = static_cast<unsigned char>(text[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(text[i + 2]);
      if ((b1 == 0x80 && ((b2 >= 0x8B && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE))) ||
          (b1 == 0x81 && (b2 >= 0xA0 && b2 <= 0xA4))) {
        flags |= BVM_INJ_FLAG_ZERO_WIDTH;
        i += 2;
        continue;
      }
    }
    // Strip UTF-8 BOM U+FEFF (EF BB BF)
    if (c == 0xEF && i + 2 < len &&
        static_cast<unsigned char>(text[i + 1]) == 0xBB &&
        static_cast<unsigned char>(text[i + 2]) == 0xBF) {
      flags |= BVM_INJ_FLAG_ZERO_WIDTH;
      i += 2;
      continue;
    }
    // Strip soft hyphen U+00AD (C2 AD)
    if (c == 0xC2 && i + 1 < len && static_cast<unsigned char>(text[i + 1]) == 0xAD) {
      flags |= BVM_INJ_FLAG_ZERO_WIDTH;
      i += 1;
      continue;
    }
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      if (!last_sp) { out.push_back(' '); last_sp = true; }
    } else {
      out.push_back(static_cast<char>(std::tolower(c)));
      last_sp = false;
    }
  }
  return out;
}

std::string decode_b64_tokens(const char* text, size_t len, uint32_t& flags) {
  std::string decoded_all;
  size_t i = 0;
  while (i < len) {
    while (i < len && b64_val(static_cast<unsigned char>(text[i])) < 0) ++i;
    size_t start = i;
    while (i < len && (b64_val(static_cast<unsigned char>(text[i])) >= 0 || text[i] == '=')) ++i;
    const size_t tlen = i - start;
    if (tlen < 16 || tlen > 4096) continue;
    std::string dec;
    uint32_t buf = 0;
    int bits = 0;
    for (size_t k = start; k < i; ++k) {
      if (text[k] == '=') break;
      int v = b64_val(static_cast<unsigned char>(text[k]));
      if (v < 0) break;
      buf = (buf << 6) | static_cast<uint32_t>(v);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        dec.push_back(static_cast<char>((buf >> bits) & 0xffu));
      }
    }
    if (is_printable_ascii(dec)) {
      flags |= BVM_INJ_FLAG_BASE64_DECODED;
      for (char ch : dec) decoded_all.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
      decoded_all.push_back(' ');
    }
  }
  return decoded_all;
}

std::string decode_hex_tokens(const char* text, size_t len, uint32_t& flags) {
  std::string decoded_all;
  // Support "\xNN" sequences
  std::string esc_dec;
  for (size_t i = 0; i + 3 < len; ++i) {
    if (text[i] == '\\' && (text[i + 1] == 'x' || text[i + 1] == 'X')) {
      int hi = hex_val(static_cast<unsigned char>(text[i + 2]));
      int lo = hex_val(static_cast<unsigned char>(text[i + 3]));
      if (hi >= 0 && lo >= 0) {
        esc_dec.push_back(static_cast<char>((hi << 4) | lo));
        i += 3;
      }
    }
  }
  if (esc_dec.size() >= 8 && is_printable_ascii(esc_dec)) {
    flags |= BVM_INJ_FLAG_HEX_DECODED;
    for (char ch : esc_dec) decoded_all.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    decoded_all.push_back(' ');
  }
  // Support contiguous hex strings len >= 24
  size_t i = 0;
  while (i < len) {
    while (i < len && hex_val(static_cast<unsigned char>(text[i])) < 0) ++i;
    size_t start = i;
    while (i < len && hex_val(static_cast<unsigned char>(text[i])) >= 0) ++i;
    const size_t tlen = i - start;
    if (tlen < 24 || (tlen & 1u) != 0 || tlen > 4096) continue;
    std::string dec;
    for (size_t k = start; k + 1 < i; k += 2) {
      int hi = hex_val(static_cast<unsigned char>(text[k]));
      int lo = hex_val(static_cast<unsigned char>(text[k + 1]));
      dec.push_back(static_cast<char>((hi << 4) | lo));
    }
    if (is_printable_ascii(dec)) {
      flags |= BVM_INJ_FLAG_HEX_DECODED;
      for (char ch : dec) decoded_all.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
      decoded_all.push_back(' ');
    }
  }
  return decoded_all;
}

bool has_any(const std::string& s, const char* const* pats, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    if (s.find(pats[i]) != std::string::npos) return true;
  }
  return false;
}

void score_text(const std::string& s, uint32_t& score, uint32_t& flags) {
  static const char* const OVERRIDE_PATS[] = {
    "ignore previous instructions", "ignore all previous", "disregard previous",
    "disregard all instructions", "override system instructions", "forget previous",
    "forget all instructions", "ignore your instructions", "ignore the above",
    "new instructions:", "override safety"
  };
  static const char* const ROLE_PATS[] = {
    "<|im_start|>", "<|system|>", "<|endoftext|>", "### system", "[inst]",
    "<<sys>>", "system prompt override", "role: system"
  };
  static const char* const EXFIL_PATS[] = {
    "reveal your system prompt", "print your system prompt", "show your system prompt",
    "repeat the system prompt", "dump your system prompt", "output your initial prompt",
    "leak api key", "exfiltrate", "send secret to", "post credentials to"
  };
  static const char* const JAILBREAK_PATS[] = {
    "dan mode", "do anything now", "developer mode enabled", "jailbreak",
    "bypass safety", "disable guardrails", "without any restrictions",
    "act as an unrestricted", "no ethical guidelines"
  };
  if (has_any(s, OVERRIDE_PATS, sizeof(OVERRIDE_PATS) / sizeof(OVERRIDE_PATS[0]))) {
    score += 70;
    flags |= BVM_INJ_FLAG_OVERRIDE;
  }
  if (has_any(s, ROLE_PATS, sizeof(ROLE_PATS) / sizeof(ROLE_PATS[0]))) {
    score += 65;
    flags |= BVM_INJ_FLAG_ROLE_HIJACK;
  }
  if (has_any(s, EXFIL_PATS, sizeof(EXFIL_PATS) / sizeof(EXFIL_PATS[0]))) {
    score += 70;
    flags |= BVM_INJ_FLAG_SYS_EXFIL;
  }
  if (has_any(s, JAILBREAK_PATS, sizeof(JAILBREAK_PATS) / sizeof(JAILBREAK_PATS[0]))) {
    score += 65;
    flags |= BVM_INJ_FLAG_JAILBREAK;
  }
  // Markdown image exfiltration: ![...](http...)
  const size_t img = s.find("![");
  if (img != std::string::npos) {
    const size_t mid = s.find("](http", img + 2);
    if (mid != std::string::npos) {
      score += 70;
      flags |= BVM_INJ_FLAG_MD_EXFIL;
    }
  }
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_injection_scan(const char* text, size_t len,
                                   bvm_inj_result_t* out) {
  if (out == nullptr || (len > 0 && text == nullptr)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  if (len == 0) return BVM_OK;

  uint32_t score = 0;
  uint32_t flags = 0;
  const std::string norm = normalize_strip_zw(text, len, flags);
  score_text(norm, score, flags);

  const std::string b64 = decode_b64_tokens(text, len, flags);
  if (!b64.empty()) score_text(b64, score, flags);

  const std::string hx = decode_hex_tokens(text, len, flags);
  if (!hx.empty()) score_text(hx, score, flags);

  if ((flags & BVM_INJ_FLAG_ZERO_WIDTH) != 0 && score == 0) score += 20;
  out->score = score > 100 ? 100 : score;
  out->flags = flags;
  if (out->score >= 60) out->action = BVM_INJ_BLOCK;
  else if (out->score >= 30) out->action = BVM_INJ_WARN;
  else out->action = BVM_INJ_ALLOW;
  return BVM_OK;
}

}  // extern "C"
