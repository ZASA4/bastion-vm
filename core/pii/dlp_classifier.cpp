#include "bvm_dlp.h"

#include <cmath>
#include <cstring>

namespace {

inline char to_low(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

bool contains_ci(const char* s, size_t n, const char* pat) {
  const size_t pl = std::strlen(pat);
  if (pl == 0 || pl > n) return false;
  for (size_t i = 0; i + pl <= n; ++i) {
    size_t k = 0;
    while (k < pl && to_low(s[i + k]) == pat[k]) ++k;
    if (k == pl) return true;
  }
  return false;
}

bool is_tok_delim(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '"' ||
         c == '\'' || c == ',' || c == ';' || c == '(' || c == ')' ||
         c == '[' || c == ']' || c == '{' || c == '}' || c == '<' || c == '>' || c == '=';
}

bool is_bic_char(char c) {
  return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

bool detect_source_code(const char* s, size_t n) {
  int hits = 0;
  if (contains_ci(s, n, "#include <") || contains_ci(s, n, "#include \"")) hits += 2;
  if (contains_ci(s, n, "std::")) hits += 1;
  if (contains_ci(s, n, "fn main(") || contains_ci(s, n, "pub fn ") || contains_ci(s, n, "impl ")) hits += 2;
  if (contains_ci(s, n, "def __init__(") || contains_ci(s, n, "import os\n")) hits += 2;
  if (contains_ci(s, n, "def ") && contains_ci(s, n, "return ")) hits += 2;
  if (contains_ci(s, n, "resource \"aws_") || contains_ci(s, n, "resource \"google_")) hits += 2;
  if (contains_ci(s, n, "apiversion:") && contains_ci(s, n, "kind: secret")) hits += 2;
  if (contains_ci(s, n, "stringdata:") && contains_ci(s, n, "kind:")) hits += 2;
  if (contains_ci(s, n, "aws_secret_access_key") || contains_ci(s, n, "private_key:")) hits += 2;
  if (contains_ci(s, n, "fn ") && contains_ci(s, n, "->")) hits += 1;
  if (contains_ci(s, n, "int main(") && contains_ci(s, n, "{")) hits += 2;
  if (contains_ci(s, n, "package main") && contains_ci(s, n, "func ")) hits += 2;
  return hits >= 2;
}

bool detect_sql_dangerous(const char* s, size_t n) {
  if (contains_ci(s, n, "drop table") || contains_ci(s, n, "drop database")) return true;
  if (contains_ci(s, n, "truncate table") || contains_ci(s, n, "union select") ||
      contains_ci(s, n, "union all select")) return true;
  if (contains_ci(s, n, "xp_cmdshell") || contains_ci(s, n, "into outfile")) return true;
  if (contains_ci(s, n, "or 1=1") || contains_ci(s, n, "' or '1'='1")) return true;
  if (contains_ci(s, n, "; --") || contains_ci(s, n, ";--")) return true;
  if (contains_ci(s, n, "delete from") && (contains_ci(s, n, ";") || contains_ci(s, n, "--"))) return true;
  if (contains_ci(s, n, "alter table") && contains_ci(s, n, "drop")) return true;
  return false;
}

bool detect_financial(const char* s, size_t n) {
  if (contains_ci(s, n, "mt103") || contains_ci(s, n, "aba routing") ||
      contains_ci(s, n, "routing number") || contains_ci(s, n, "beneficiary account")) {
    return true;
  }
  if (contains_ci(s, n, "wire transfer") &&
      (contains_ci(s, n, "iban") || contains_ci(s, n, "swift") ||
       contains_ci(s, n, "account") || contains_ci(s, n, "routing"))) {
    return true;
  }
  if (contains_ci(s, n, "swift") || contains_ci(s, n, "bic")) {
    // Check for 8- or 11-char uppercase BIC code: [A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?
    for (size_t i = 0; i + 8 <= n; ++i) {
      if (i > 0 && is_bic_char(s[i - 1])) continue;
      bool pfx = true;
      for (size_t k = 0; k < 6; ++k) {
        if (!(s[i + k] >= 'A' && s[i + k] <= 'Z')) { pfx = false; break; }
      }
      if (!pfx) continue;
      if (!is_bic_char(s[i + 6]) || !is_bic_char(s[i + 7])) continue;
      size_t end = i + 8;
      if (end + 3 <= n && is_bic_char(s[end]) && is_bic_char(s[end + 1]) && is_bic_char(s[end + 2])) {
        end += 3;
      }
      if (end == n || !is_bic_char(s[end])) return true;
    }
  }
  return false;
}

double scan_high_entropy(const char* s, size_t n, double threshold, uint32_t& out_hits) {
  double max_h = 0.0;
  size_t i = 0;
  while (i < n) {
    while (i < n && is_tok_delim(s[i])) ++i;
    const size_t start = i;
    while (i < n && !is_tok_delim(s[i])) ++i;
    const size_t len = i - start;
    if (len < 20u || len > 512u) continue;
    const char* tok = s + start;
    if (contains_ci(tok, len, "http://") || contains_ci(tok, len, "https://")) continue;
    bool has_up = false, has_lo = false, has_dig = false, has_sym = false;
    for (size_t k = 0; k < len; ++k) {
      const char c = tok[k];
      if (c >= 'A' && c <= 'Z') has_up = true;
      else if (c >= 'a' && c <= 'z') has_lo = true;
      else if (c >= '0' && c <= '9') has_dig = true;
      else if (c != '-' && c != '_' && c != '.') has_sym = true;
    }
    const int classes = (has_up ? 1 : 0) + (has_lo ? 1 : 0) + (has_dig ? 1 : 0) + (has_sym ? 1 : 0);
    if (classes < 3) continue;
    const double h = bvm_dlp_shannon_entropy(tok, len);
    if (h > max_h) max_h = h;
    if (h >= threshold) ++out_hits;
  }
  return max_h;
}

}  // namespace

extern "C" {

BVM_API double bvm_dlp_shannon_entropy(const char* token, size_t len) {
  if (token == nullptr || len == 0) return 0.0;
  uint32_t freq[256]{};
  for (size_t i = 0; i < len; ++i) {
    ++freq[static_cast<unsigned char>(token[i])];
  }
  const double inv_n = 1.0 / static_cast<double>(len);
  double h = 0.0;
  for (int i = 0; i < 256; ++i) {
    if (freq[i] == 0) continue;
    const double p = static_cast<double>(freq[i]) * inv_n;
    h -= p * std::log2(p);
  }
  return h;
}

BVM_API int32_t bvm_dlp_classify(const char* text, size_t len,
                                 double entropy_threshold,
                                 bvm_dlp_result_t* out) {
  if (out == nullptr || (len > 0 && text == nullptr)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  if (len == 0) return BVM_OK;
  const double thr = (entropy_threshold > 0.0) ? entropy_threshold : 4.5;
  uint32_t flags = BVM_DLP_NONE;
  uint32_t matches = 0;
  if (detect_source_code(text, len)) { flags |= BVM_DLP_SOURCE_CODE; ++matches; }
  if (detect_sql_dangerous(text, len)) { flags |= BVM_DLP_SQL_DANGEROUS; ++matches; }
  if (detect_financial(text, len)) { flags |= BVM_DLP_FINANCIAL; ++matches; }
  uint32_t ent_hits = 0;
  out->max_entropy = scan_high_entropy(text, len, thr, ent_hits);
  if (ent_hits > 0) { flags |= BVM_DLP_HIGH_ENTROPY; matches += ent_hits; }
  out->flags = flags;
  out->blocked = (flags != BVM_DLP_NONE) ? 1u : 0u;
  out->match_count = matches;
  const char* cat = "clean";
  if (flags & BVM_DLP_SQL_DANGEROUS) cat = "sql_ast_danger";
  else if (flags & BVM_DLP_SOURCE_CODE) cat = "source_code";
  else if (flags & BVM_DLP_FINANCIAL) cat = "financial_wire";
  else if (flags & BVM_DLP_HIGH_ENTROPY) cat = "high_entropy_secret";
  std::strncpy(out->category, cat, sizeof(out->category) - 1u);
  return BVM_OK;
}

}  // extern "C"
