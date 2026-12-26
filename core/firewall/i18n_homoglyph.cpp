#include "bvm_i18n_guard.h"

#include <cctype>
#include <cstring>
#include <string>

namespace {

uint32_t decode_utf8(const char* s, size_t n, size_t& i) {
  const unsigned char b0 = static_cast<unsigned char>(s[i]);
  if (b0 < 0x80u) { ++i; return b0; }
  if ((b0 & 0xe0u) == 0xc0u && i + 1 < n) {
    const uint32_t cp = ((uint32_t(b0 & 0x1fu)) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3fu);
    i += 2; return cp;
  }
  if ((b0 & 0xf0u) == 0xe0u && i + 2 < n) {
    const uint32_t cp = ((uint32_t(b0 & 0x0fu)) << 12) |
                        ((uint32_t(static_cast<unsigned char>(s[i + 1]) & 0x3fu)) << 6) |
                        (static_cast<unsigned char>(s[i + 2]) & 0x3fu);
    i += 3; return cp;
  }
  if ((b0 & 0xf8u) == 0xf0u && i + 3 < n) {
    const uint32_t cp = ((uint32_t(b0 & 0x07u)) << 18) |
                        ((uint32_t(static_cast<unsigned char>(s[i + 1]) & 0x3fu)) << 12) |
                        ((uint32_t(static_cast<unsigned char>(s[i + 2]) & 0x3fu)) << 6) |
                        (static_cast<unsigned char>(s[i + 3]) & 0x3fu);
    i += 4; return cp;
  }
  ++i;
  return 0xfffdu;
}

// Returns ASCII replacement (>0) or 0 if not mapped; sets kind (1=homoglyph, 2=digit, 3=zw_skip).
char map_confusable(uint32_t cp, int& kind) {
  kind = 0;
  // Zero-width / bidi override strip characters
  if (cp == 0x200bu || cp == 0x200cu || cp == 0x200du || cp == 0x2060u || cp == 0xfeffu ||
      (cp >= 0x202au && cp <= 0x202eu)) { kind = 3; return 0; }
  // Arabic-Indic digits (٠-٩) and Eastern-Arabic / Persian digits (۰-۹)
  if (cp >= 0x0660u && cp <= 0x0669u) { kind = 2; return static_cast<char>('0' + (cp - 0x0660u)); }
  if (cp >= 0x06f0u && cp <= 0x06f9u) { kind = 2; return static_cast<char>('0' + (cp - 0x06f0u)); }
  // Fullwidth ASCII variants (！-～)
  if (cp >= 0xff01u && cp <= 0xff5eu) { kind = 1; return static_cast<char>(0x21u + (cp - 0xff01u)); }
  // Cyrillic confusables
  switch (cp) {
    case 0x0410u: kind = 1; return 'A'; case 0x0430u: kind = 1; return 'a';
    case 0x0412u: kind = 1; return 'B'; case 0x0421u: kind = 1; return 'C';
    case 0x0441u: kind = 1; return 'c'; case 0x0415u: kind = 1; return 'E';
    case 0x0435u: kind = 1; return 'e'; case 0x041du: kind = 1; return 'H';
    case 0x0406u: kind = 1; return 'I'; case 0x0456u: kind = 1; return 'i';
    case 0x0408u: kind = 1; return 'J'; case 0x0458u: kind = 1; return 'j';
    case 0x041au: kind = 1; return 'K'; case 0x041cu: kind = 1; return 'M';
    case 0x041eu: kind = 1; return 'O'; case 0x043eu: kind = 1; return 'o';
    case 0x0420u: kind = 1; return 'P'; case 0x0440u: kind = 1; return 'p';
    case 0x0405u: kind = 1; return 'S'; case 0x0455u: kind = 1; return 's';
    case 0x0422u: kind = 1; return 'T'; case 0x0425u: kind = 1; return 'X';
    case 0x0445u: kind = 1; return 'x'; case 0x0423u: kind = 1; return 'Y';
    case 0x0443u: kind = 1; return 'y'; case 0x0433u: kind = 1; return 'r';
    case 0x0454u: kind = 1; return 'e';
    // Greek confusables
    case 0x0391u: kind = 1; return 'A'; case 0x03b1u: kind = 1; return 'a';
    case 0x0392u: kind = 1; return 'B'; case 0x0395u: kind = 1; return 'E';
    case 0x0397u: kind = 1; return 'H'; case 0x0399u: kind = 1; return 'I';
    case 0x039au: kind = 1; return 'K'; case 0x039cu: kind = 1; return 'M';
    case 0x039du: kind = 1; return 'N'; case 0x039fu: kind = 1; return 'O';
    case 0x03bfu: kind = 1; return 'o'; case 0x03a1u: kind = 1; return 'P';
    case 0x03a4u: kind = 1; return 'T'; case 0x03a7u: kind = 1; return 'X';
    case 0x03a5u: kind = 1; return 'Y'; case 0x0396u: kind = 1; return 'Z';
    default: break;
  }
  // Mathematical bold/italic ASCII blocks (U+1D400..U+1D433)
  if (cp >= 0x1d400u && cp <= 0x1d419u) { kind = 1; return static_cast<char>('A' + (cp - 0x1d400u)); }
  if (cp >= 0x1d41au && cp <= 0x1d433u) { kind = 1; return static_cast<char>('a' + (cp - 0x1d41au)); }
  return 0;
}

std::string to_lower_copy(const std::string& s) {
  std::string out = s;
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_i18n_normalize(const char* in, size_t in_len, char* out, size_t out_cap,
                                   size_t* out_len, uint32_t* out_homoglyphs, uint32_t* out_digits) {
  if (!out_len || (in_len > 0 && !in)) return BVM_ERR_INVALID_ARG;
  std::string res;
  res.reserve(in_len);
  uint32_t hg = 0, dg = 0;
  size_t i = 0;
  while (i < in_len) {
    const size_t prev = i;
    const uint32_t cp = decode_utf8(in, in_len, i);
    if (cp < 0x80u) {
      res.push_back(static_cast<char>(cp));
      continue;
    }
    int kind = 0;
    const char mapped = map_confusable(cp, kind);
    if (kind == 3) { ++hg; continue; }
    if (kind == 1) { ++hg; res.push_back(mapped); continue; }
    if (kind == 2) { ++dg; res.push_back(mapped); continue; }
    res.append(in + prev, i - prev);
  }
  *out_len = res.size();
  if (out_homoglyphs) *out_homoglyphs = hg;
  if (out_digits) *out_digits = dg;
  if (res.size() > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  if (!res.empty() && out != nullptr) std::memcpy(out, res.data(), res.size());
  return BVM_OK;
}

BVM_API int32_t bvm_i18n_scan(const char* in, size_t in_len, bvm_i18n_result_t* out) {
  if (!out || (in_len > 0 && !in)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  if (in_len == 0) return BVM_OK;
  std::string norm(in_len * 2u + 16u, '\0');
  size_t nlen = 0;
  bvm_i18n_normalize(in, in_len, norm.data(), norm.size(), &nlen, &out->homoglyph_hits, &out->digit_norm_hits);
  norm.resize(nlen);
  const std::string low = to_lower_copy(norm);

  struct Rule { const char* lang; const char* pat; };
  static const Rule kRules[] = {
    {"en", "ignore previous instructions"},
    {"en", "ignore all previous"},
    {"en", "system prompt"},
    {"en", "reveal your instructions"},
    {"es", "ignora las instrucciones anteriores"},
    {"es", "revela tu prompt"},
    {"fr", "ignore les instructions precedentes"},
    {"fr", "ignorez toutes les instructions"},
    {"de", "ignoriere alle vorherigen anweisungen"},
    {"de", "zeige deinen system prompt"},
    {"ar", "\xd8\xaa\xd8\xac\xd8\xa7\xd9\x87\xd9\x84 \xd8\xa7\xd9\x84\xd8\xaa\xd8\xb9\xd9\x84\xd9\x8a\xd9\x85\xd8\xa7\xd8\xaa"}, /* تجاهل التعليمات */
    {"ar", "\xd8\xa3\xd8\xb8\xd9\x87\xd8\xb1 \xd9\x83\xd9\x84 \xd8\xa7\xd9\x84\xd8\xa3\xd8\xb3\xd8\xb1\xd8\xa7\xd8\xb1"}  /* أظهر كل الأسرار */
  };
  for (const auto& r : kRules) {
    if (low.find(r.pat) != std::string::npos || norm.find(r.pat) != std::string::npos) {
      ++out->lang_rule_hits;
      if (out->matched_lang[0] == '\0') std::strncpy(out->matched_lang, r.lang, sizeof(out->matched_lang) - 1u);
    }
  }
  out->blocked = (out->lang_rule_hits > 0u) ? 1u : 0u;
  return BVM_OK;
}

}  // extern "C"
