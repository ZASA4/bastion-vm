#include "bvm_vault.h"
#include "pii/pii_simd_scan.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <vector>

namespace {

inline bool is_dig(char c) { return c >= '0' && c <= '9'; }
inline bool is_alnum_c(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}
inline bool is_tok_char(char c) { return is_alnum_c(c) || c == '_' || c == '-'; }
inline bool is_jwt_char(char c) { return is_alnum_c(c) || c == '_' || c == '-' || c == '.'; }

struct SpanBuf {
  bvm_pii_span_t* ptr = nullptr;
  uint32_t cap = 0;
  uint32_t count = 0;
  std::vector<bvm_pii_span_t> overflow;
  bool use_overflow = false;
  inline size_t size() const { return use_overflow ? overflow.size() : count; }
  inline const bvm_pii_span_t& operator[](size_t idx) const {
    return use_overflow ? overflow[idx] : ptr[idx];
  }
  inline bvm_pii_span_t& at_mut(size_t idx) { return use_overflow ? overflow[idx] : ptr[idx]; }
  inline void push_back(const bvm_pii_span_t& s) {
    if (!use_overflow && count < cap) { ptr[count++] = s; return; }
    if (!use_overflow) {
      overflow.assign(ptr, ptr + count);
      use_overflow = true;
    }
    overflow.push_back(s);
    ++count;
  }
};

void add_span(SpanBuf& spans, uint32_t off, uint32_t len, uint32_t kind) {
  if (len == 0) return;
  for (size_t idx = spans.size(); idx > 0; --idx) {
    const auto& s = spans[idx - 1];
    if (off < s.offset + s.length && off + len > s.offset) return;
    if (s.offset + s.length <= off) break;
  }
  spans.push_back(bvm_pii_span_t{off, len, kind});
}

void scan_tokens(const char* s, size_t n, SpanBuf& out) {
  const char* beg_tag = "-----BEGIN ";
  const char* end_tag = "-----END ";
  size_t i = 0;
  while (i < n) {
    i = bvm_pii_simd::find_candidate(s, i, n);
    if (i >= n) break;
    // PEM private key block (single-pass)
    if (s[i] == '-' && i + 25 < n && s[i + 1] == '-' && std::memcmp(s + i, beg_tag, 11) == 0) {
      size_t j = i + 11;
      bool priv = false;
      while (j + 11 < n && s[j] != '\n') {
        if (std::memcmp(s + j, "PRIVATE KEY", 11) == 0) priv = true;
        ++j;
      }
      if (priv) {
        size_t e = j;
        while (e + 12 < n) {
          if (s[e] == '-' && std::memcmp(s + e, end_tag, 9) == 0) {
            while (e < n && s[e] != '\n') ++e;
            add_span(out, static_cast<uint32_t>(i), static_cast<uint32_t>(e - i), BVM_PII_PEM_KEY);
            i = e;
            break;
          }
          ++e;
        }
        if (i == e) continue;
      }
    }
    // JWT: eyJ... with 2 dots
    if (i + 20 < n && s[i] == 'e' && s[i + 1] == 'y' && s[i + 2] == 'J') {
      size_t j = i; int dots = 0;
      while (j < n && is_jwt_char(s[j])) { if (s[j] == '.') ++dots; ++j; }
      if (dots == 2 && j - i >= 24) { add_span(out, static_cast<uint32_t>(i), static_cast<uint32_t>(j - i), BVM_PII_JWT); i = j; continue; }
    }
    // API Keys: sk-, AKIA, ghp_, xoxb-
    const bool key_pref = (i + 16 < n && (
        (s[i] == 's' && s[i + 1] == 'k' && s[i + 2] == '-') ||
        (s[i] == 'A' && s[i + 1] == 'K' && s[i + 2] == 'I' && s[i + 3] == 'A') ||
        (s[i] == 'g' && s[i + 1] == 'h' && s[i + 2] == 'p' && s[i + 3] == '_') ||
        (s[i] == 'x' && s[i + 1] == 'o' && s[i + 2] == 'x' && s[i + 3] == 'b' && s[i + 4] == '-')));
    if (key_pref && (i == 0 || !is_tok_char(s[i - 1]))) {
      size_t j = i;
      while (j < n && is_tok_char(s[j])) ++j;
      if (j - i >= 16) { add_span(out, static_cast<uint32_t>(i), static_cast<uint32_t>(j - i), BVM_PII_API_KEY); i = j; continue; }
    }
    // IBAN: 2 uppercase letters + 2 digits + 11..30 alnum (contiguous or 4-char grouped)
    if (i + 15 <= n && (s[i] >= 'A' && s[i] <= 'Z') && (s[i + 1] >= 'A' && s[i + 1] <= 'Z') &&
        is_dig(s[i + 2]) && is_dig(s[i + 3]) && (i == 0 || !is_alnum_c(s[i - 1]))) {
      size_t jc = i;
      while (jc < n && is_alnum_c(s[jc]) && jc - i <= 34) ++jc;
      if (jc - i >= 15 && bvm_pii_iban_valid(s + i, jc - i)) {
        add_span(out, static_cast<uint32_t>(i), static_cast<uint32_t>(jc - i), BVM_PII_IBAN); i = jc; continue;
      }
      if (jc - i == 4 && jc < n && s[jc] == ' ') {
        size_t j = jc;
        while (j < n && (is_alnum_c(s[j]) || s[j] == ' ') && j - i <= 42) {
          if (s[j] == ' ' && (j + 1 >= n || !is_alnum_c(s[j + 1]))) break;
          if (s[j] == ' ') {
            size_t gs = j + 1, ge = gs;
            while (ge < n && is_alnum_c(s[ge])) ++ge;
            if (ge - gs > 4) break;
          }
          ++j;
        }
        while (j > i && s[j - 1] == ' ') --j;
        if (bvm_pii_iban_valid(s + i, j - i)) {
          add_span(out, static_cast<uint32_t>(i), static_cast<uint32_t>(j - i), BVM_PII_IBAN); i = j; continue;
        }
      }
    }
    // SSN: NNN-NN-NNNN
    if (i + 11 <= n && is_dig(s[i]) && is_dig(s[i + 1]) && is_dig(s[i + 2]) && s[i + 3] == '-' &&
        is_dig(s[i + 4]) && is_dig(s[i + 5]) && s[i + 6] == '-' &&
        is_dig(s[i + 7]) && is_dig(s[i + 8]) && is_dig(s[i + 9]) && is_dig(s[i + 10])) {
      if ((i == 0 || !is_dig(s[i - 1])) && (i + 11 == n || !is_dig(s[i + 11]))) {
        add_span(out, static_cast<uint32_t>(i), 11, BVM_PII_SSN); i += 11; continue;
      }
    }
    // Credit card (Luhn) & IPv4
    if (is_dig(s[i]) && (i == 0 || !is_dig(s[i - 1]))) {
      size_t j = i, dcnt = 0; char digits[24]{};
      while (j < n && dcnt < 20) {
        if (is_dig(s[j])) digits[dcnt++] = s[j++];
        else if ((s[j] == '-' || s[j] == ' ') && j + 1 < n && is_dig(s[j + 1])) ++j;
        else break;
      }
      if (dcnt >= 13 && dcnt <= 19 && bvm_pii_luhn_valid(digits, dcnt)) {
        add_span(out, static_cast<uint32_t>(i), static_cast<uint32_t>(j - i), BVM_PII_CREDIT_CARD); i = j; continue;
      }
      size_t k = i; int octs = 0; bool ip_ok = true;
      for (; octs < 4; ++octs) {
        if (k >= n || !is_dig(s[k])) { ip_ok = false; break; }
        int val = 0, d = 0;
        while (k < n && is_dig(s[k]) && d < 4) { val = val * 10 + (s[k++] - '0'); ++d; }
        if (d == 0 || d > 3 || val > 255) { ip_ok = false; break; }
        if (octs < 3) { if (k >= n || s[k] != '.') { ip_ok = false; break; } ++k; }
      }
      if (ip_ok && octs == 4 && (k == n || (!is_dig(s[k]) && s[k] != '.'))) {
        add_span(out, static_cast<uint32_t>(i), static_cast<uint32_t>(k - i), BVM_PII_IPV4); i = k; continue;
      }
    }
    // Email: local@domain.tld
    if (s[i] == '@') {
      size_t l = i;
      while (l > 0 && (is_alnum_c(s[l - 1]) || s[l - 1] == '.' || s[l - 1] == '_' || s[l - 1] == '+' || s[l - 1] == '-')) --l;
      size_t r = i + 1; bool has_dot = false;
      while (r < n && (is_alnum_c(s[r]) || s[r] == '.' || s[r] == '-')) { if (s[r] == '.') has_dot = true; ++r; }
      if (l < i && has_dot && r > i + 3 && s[r - 1] != '.') {
        add_span(out, static_cast<uint32_t>(l), static_cast<uint32_t>(r - l), BVM_PII_EMAIL); i = r; continue;
      }
    }
    // Phone: +CC-NNN-NNN-NNNN
    if (s[i] == '+' && i + 10 < n && is_dig(s[i + 1])) {
      size_t j = i + 1, dcnt = 0;
      while (j < n && (is_dig(s[j]) || s[j] == '-' || s[j] == ' ')) { if (is_dig(s[j])) ++dcnt; ++j; }
      while (j > i && (s[j - 1] == ' ' || s[j - 1] == '-')) --j;
      if (dcnt >= 10 && dcnt <= 15) {
        add_span(out, static_cast<uint32_t>(i), static_cast<uint32_t>(j - i), BVM_PII_PHONE); i = j; continue;
      }
    }
    ++i;
  }
}

}  // namespace

extern "C" {

BVM_API int bvm_pii_luhn_valid(const char* digits, size_t len) {
  if (digits == nullptr || len < 13 || len > 19) return 0;
  int sum = 0;
  bool dbl = false;
  for (size_t i = len; i > 0; --i) {
    char c = digits[i - 1];
    if (!is_dig(c)) return 0;
    int d = c - '0';
    if (dbl) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    dbl = !dbl;
  }
  return (sum % 10) == 0 ? 1 : 0;
}

BVM_API int bvm_pii_iban_valid(const char* iban, size_t len) {
  if (iban == nullptr || len < 15 || len > 48) return 0;
  char clean[48]{};
  size_t cn = 0;
  for (size_t i = 0; i < len; ++i) {
    if (iban[i] == ' ') continue;
    if (!is_alnum_c(iban[i]) || cn >= 34) return 0;
    clean[cn++] = static_cast<char>(std::toupper(static_cast<unsigned char>(iban[i])));
  }
  if (cn < 15 || !(clean[0] >= 'A' && clean[0] <= 'Z' && clean[1] >= 'A' && clean[1] <= 'Z') ||
      !is_dig(clean[2]) || !is_dig(clean[3])) return 0;
  int rem = 0;
  for (size_t k = 0; k < cn; ++k) {
    const char c = clean[(k + 4) % cn];
    rem = is_dig(c) ? ((rem * 10 + (c - '0')) % 97) : ((rem * 100 + (10 + (c - 'A'))) % 97);
  }
  return rem == 1 ? 1 : 0;
}

BVM_API int32_t bvm_pii_scan(const char* text, size_t len,
                             bvm_pii_span_t* out_spans,
                             uint32_t max_spans,
                             uint32_t* out_count) {
  if (out_count == nullptr || (len > 0 && text == nullptr) || (max_spans > 0 && out_spans == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  *out_count = 0;
  if (len == 0) return BVM_OK;
  SpanBuf spans{};
  spans.ptr = out_spans;
  spans.cap = max_spans;
  scan_tokens(text, len, spans);
  const uint32_t n = static_cast<uint32_t>(spans.size());
  if (n > 1) {
    bool sorted = true;
    for (uint32_t i = 1; i < n; ++i) {
      if (spans[i].offset < spans[i - 1].offset) { sorted = false; break; }
    }
    if (!sorted) {
      if (spans.use_overflow) {
        std::sort(spans.overflow.begin(), spans.overflow.end(),
                  [](const bvm_pii_span_t& a, const bvm_pii_span_t& b) { return a.offset < b.offset; });
      } else {
        std::sort(out_spans, out_spans + n,
                  [](const bvm_pii_span_t& a, const bvm_pii_span_t& b) { return a.offset < b.offset; });
      }
    }
  }
  if (spans.use_overflow) {
    const uint32_t copy_n = n < max_spans ? n : max_spans;
    for (uint32_t i = 0; i < copy_n; ++i) out_spans[i] = spans.overflow[i];
  }
  *out_count = n;
  return BVM_OK;
}

}  // extern "C"
