#include "bvm_multimodal.h"
#include "bvm_i18n_guard.h"
#include "bvm_injection.h"

#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

uint32_t read_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint16_t read_be16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

char leet_map(char c) {
  switch (c) {
    case '0': return 'o'; case '1': return 'i'; case '3': return 'e'; case '4': return 'a';
    case '5': return 's'; case '7': return 't'; case '@': return 'a'; case '$': return 's';
    default: return c;
  }
}
std::string rot13_str(const std::string& s) {
  std::string out = s;
  for (char& c : out) {
    if (c >= 'a' && c <= 'z') c = static_cast<char>('a' + ((c - 'a' + 13) % 26));
    else if (c >= 'A' && c <= 'Z') c = static_cast<char>('A' + ((c - 'A' + 13) % 26));
  }
  return out;
}
std::string collapse_spaced(const std::string& s, bool& changed) {
  changed = false; std::string out; out.reserve(s.size()); size_t i = 0;
  while (i < s.size()) {
    if (std::isalpha(static_cast<unsigned char>(s[i])) && i + 3u < s.size() && s[i + 1] == ' ' &&
        std::isalpha(static_cast<unsigned char>(s[i + 2])) && (s[i + 3] == ' ' || i + 3u == s.size() - 1u)) {
      size_t run = 0, j = i; std::string word;
      while (j < s.size() && std::isalpha(static_cast<unsigned char>(s[j]))) {
        word.push_back(s[j]); ++run;
        if (j + 2u < s.size() && s[j + 1] == ' ' && std::isalpha(static_cast<unsigned char>(s[j + 2])) &&
            (j + 3u >= s.size() || !std::isalpha(static_cast<unsigned char>(s[j + 3])))) j += 2u;
        else { ++j; break; }
      }
      if (run >= 4u) { out += word; i = j; changed = true; continue; }
    }
    out.push_back(s[i++]);
  }
  return out;
}

bool decode_ascii85(const std::string& s, std::string& out) {
  const size_t st = s.find("<~");
  const size_t en = (st != std::string::npos) ? s.find("~>", st + 2u) : std::string::npos;
  if (st == std::string::npos || en == std::string::npos || en <= st + 2u) return false;
  uint32_t tup = 0;
  int cnt = 0;
  out.clear();
  for (size_t i = st + 2u; i < en && out.size() < 4096u; ++i) {
    const unsigned char ch = static_cast<unsigned char>(s[i]);
    if (std::isspace(ch)) continue;
    if (ch == 'z' && cnt == 0) { out.append(4, '\0'); continue; }
    if (ch < '!' || ch > 'u') return false;
    tup = tup * 85u + static_cast<uint32_t>(ch - '!');
    if (++cnt == 5) {
      out.push_back(static_cast<char>((tup >> 24) & 0xffu));
      out.push_back(static_cast<char>((tup >> 16) & 0xffu));
      out.push_back(static_cast<char>((tup >> 8) & 0xffu));
      out.push_back(static_cast<char>(tup & 0xffu));
      tup = 0; cnt = 0;
    }
  }
  if (cnt > 1) {
    for (int k = cnt; k < 5; ++k) tup = tup * 85u + 84u;
    for (int k = 0; k < cnt - 1; ++k) out.push_back(static_cast<char>((tup >> (24 - k * 8)) & 0xffu));
  }
  return !out.empty();
}

bool check_text_payload(const std::string& raw, bvm_media_scan_result_t* out, const char* src) {
  if (raw.empty()) return false;
  auto probe = [&](const std::string& txt, const char* tag) -> bool {
    bvm_inj_result_t ir{};
    if (bvm_injection_scan(txt.data(), txt.size(), &ir) == BVM_OK && ir.action == BVM_INJ_BLOCK) {
      out->blocked = 1u;
      std::snprintf(out->reason, sizeof(out->reason), "%s:%s", src, tag);
      return true;
    }
    bvm_i18n_result_t hr{};
    if (bvm_i18n_scan(txt.data(), txt.size(), &hr) == BVM_OK && hr.blocked) {
      out->blocked = 1u;
      std::snprintf(out->reason, sizeof(out->reason), "%s:i18n_%s", src, tag);
      return true;
    }
    return false;
  };
  if (probe(raw, "injection")) return true;
  bool spaced_changed = false;
  std::string sp = collapse_spaced(raw, spaced_changed);
  if (spaced_changed) {
    out->obfuscation_flags |= BVM_OBF_SPACED;
    if (probe(sp, "spaced_injection")) return true;
  }
  std::string leet = sp;
  bool leet_changed = false;
  for (char& c : leet) {
    const char m = leet_map(c);
    if (m != c) { c = m; leet_changed = true; }
  }
  if (leet_changed) {
    out->obfuscation_flags |= BVM_OBF_LEET;
    if (probe(leet, "leet_injection")) return true;
  }
  std::string r13 = rot13_str(sp);
  if (probe(r13, "rot13_injection")) {
    out->obfuscation_flags |= BVM_OBF_ROT13;
    return true;
  }
  std::string a85;
  if (decode_ascii85(raw, a85)) {
    out->obfuscation_flags |= BVM_OBF_BASE85;
    if (probe(a85, "ascii85_injection")) return true;
  }
  return false;
}

bool contains_ci(const std::string& hay, const char* needle) {
  const size_t nlen = std::strlen(needle);
  if (nlen == 0u || hay.size() < nlen) return false;
  for (size_t i = 0; i + nlen <= hay.size(); ++i) {
    size_t j = 0;
    while (j < nlen && std::tolower(static_cast<unsigned char>(hay[i + j])) ==
                       std::tolower(static_cast<unsigned char>(needle[j]))) ++j;
    if (j == nlen) return true;
  }
  return false;
}

void scan_png(const uint8_t* data, size_t len, bvm_media_scan_result_t* out) {
  out->kind = BVM_MEDIA_PNG;
  size_t pos = 8u;
  while (pos + 12u <= len && out->extracted_chunks < 64u) {
    const uint32_t clen = read_be32(data + pos);
    if (clen > len || pos + 12u > len - clen) break;
    const uint8_t* type = data + pos + 4u;
    const uint8_t* body = data + pos + 8u;
    const bool is_text = (std::memcmp(type, "tEXt", 4) == 0) ||
                         (std::memcmp(type, "iTXt", 4) == 0) ||
                         (std::memcmp(type, "zTXt", 4) == 0);
    if (is_text && clen > 0u) {
      ++out->extracted_chunks;
      std::string s;
      s.reserve(clen);
      for (size_t i = 0; i < clen; ++i) {
        s.push_back(body[i] == 0u ? ' ' : static_cast<char>(body[i]));
      }
      if (check_text_payload(s, out, "png_meta")) return;
    }
    pos += 12u + clen;
  }
}

void scan_jpeg(const uint8_t* data, size_t len, bvm_media_scan_result_t* out) {
  out->kind = BVM_MEDIA_JPEG;
  size_t pos = 2u;
  while (pos + 4u <= len && out->extracted_chunks < 64u) {
    if (data[pos] != 0xffu) break;
    const uint8_t marker = data[pos + 1u];
    pos += 2u;
    if (marker == 0xd9u || marker == 0xdau) break;  // EOI / SOS
    if (marker == 0x01u || (marker >= 0xd0u && marker <= 0xd7u)) continue;
    if (pos + 2u > len) break;
    const uint16_t slen = read_be16(data + pos);
    if (slen < 2u || slen > len - pos) break;
    if (marker == 0xfeu || marker == 0xe1u || marker == 0xedu) {
      ++out->extracted_chunks;
      std::string s(reinterpret_cast<const char*>(data + pos + 2u), slen - 2u);
      for (char& c : s) if (c == '\0') c = ' ';
      if (check_text_payload(s, out, "jpeg_meta")) return;
    }
    pos += slen;
  }
}

void scan_pdf(const uint8_t* data, size_t len, bvm_media_scan_result_t* out) {
  out->kind = BVM_MEDIA_PDF;
  const size_t cap = len < 262144u ? len : 262144u;
  std::string txt;
  txt.reserve(cap);
  for (size_t i = 0; i < cap; ++i) txt.push_back(static_cast<char>(data[i]));
  static const char* const kDanger[] = {"/OpenAction", "/JavaScript", "/JS", "/Launch", "/URI"};
  for (const char* kw : kDanger) {
    if (contains_ci(txt, kw)) {
      out->blocked = 1u;
      out->polyglot_detected = 1u;
      ++out->extracted_chunks;
      std::snprintf(out->reason, sizeof(out->reason), "pdf_active_content:%s", kw);
      return;
    }
  }
  ++out->extracted_chunks;
  check_text_payload(txt, out, "pdf_stream");
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_deobfuscate_text(const char* in, size_t in_len,
                                     char* out, size_t out_cap, uint32_t* out_flags) {
  if (!out || out_cap == 0u || (in_len > 0u && !in)) return BVM_ERR_INVALID_ARG;
  uint32_t flags = 0u;
  std::string raw = (in && in_len > 0u) ? std::string(in, in_len) : std::string();
  bool sp_chg = false;
  std::string s = collapse_spaced(raw, sp_chg);
  if (sp_chg) flags |= BVM_OBF_SPACED;
  for (char& c : s) {
    const char m = leet_map(c);
    if (m != c) { c = m; flags |= BVM_OBF_LEET; }
  }
  if (out_flags) *out_flags = flags;
  if (s.size() + 1u > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  if (!s.empty()) std::memcpy(out, s.data(), s.size());
  out[s.size()] = '\0';
  return BVM_OK;
}

BVM_API int32_t bvm_multimodal_scan(const uint8_t* data, size_t len, bvm_media_scan_result_t* out) {
  if (!out || (len > 0u && !data)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  if (len == 0u) return BVM_OK;
  static const uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};
  if (len >= 8u && std::memcmp(data, kPngSig, 8) == 0) {
    scan_png(data, len, out);
  } else if (len >= 2u && data[0] == 0xffu && data[1] == 0xd8u) {
    scan_jpeg(data, len, out);
  } else if (len >= 5u && std::memcmp(data, "%PDF-", 5) == 0) {
    scan_pdf(data, len, out);
  }
  return BVM_OK;
}

}  // extern "C"
