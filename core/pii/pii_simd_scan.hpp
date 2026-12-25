#ifndef BVM_PII_SIMD_SCAN_HPP
#define BVM_PII_SIMD_SCAN_HPP

#include <cstddef>
#include <cstdint>

#if defined(__aarch64__) || defined(__arm64__)
#include <arm_neon.h>
#define BVM_USE_NEON_PII 1
#endif

namespace bvm_pii_simd {

inline bool is_trigger_scalar(unsigned char c) {
  return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
         c == 'e' || c == 's' || c == 'g' || c == 'x' || c == '@' || c == '+';
}

inline size_t find_trigger_scalar(const char* s, size_t pos, size_t n) {
  for (size_t i = pos; i < n; ++i) {
    if (is_trigger_scalar(static_cast<unsigned char>(s[i]))) return i;
  }
  return n;
}

inline size_t find_trigger(const char* s, size_t pos, size_t n) {
#ifdef BVM_USE_NEON_PII
  const uint8x16_t c0 = vdupq_n_u8('0');
  const uint8x16_t c9 = vdupq_n_u8('9');
  const uint8x16_t cA = vdupq_n_u8('A');
  const uint8x16_t cZ = vdupq_n_u8('Z');
  const uint8x16_t ce = vdupq_n_u8('e');
  const uint8x16_t cs = vdupq_n_u8('s');
  const uint8x16_t cg = vdupq_n_u8('g');
  const uint8x16_t cx = vdupq_n_u8('x');
  const uint8x16_t cat = vdupq_n_u8('@');
  const uint8x16_t cpl = vdupq_n_u8('+');

  size_t i = pos;
  while (i + 16 <= n) {
    const uint8x16_t v = vld1q_u8(reinterpret_cast<const uint8_t*>(s + i));
    uint8x16_t m_dig = vandq_u8(vcgeq_u8(v, c0), vcleq_u8(v, c9));
    uint8x16_t m_up = vandq_u8(vcgeq_u8(v, cA), vcleq_u8(v, cZ));
    uint8x16_t m_tok = vorrq_u8(vorrq_u8(vceqq_u8(v, ce), vceqq_u8(v, cs)),
                                vorrq_u8(vceqq_u8(v, cg), vceqq_u8(v, cx)));
    uint8x16_t m_sym = vorrq_u8(vceqq_u8(v, cat), vceqq_u8(v, cpl));
    uint8x16_t hit = vorrq_u8(vorrq_u8(m_dig, m_up), vorrq_u8(m_tok, m_sym));
    if (vmaxvq_u8(hit) != 0) {
      for (size_t k = 0; k < 16; ++k) {
        if (is_trigger_scalar(static_cast<unsigned char>(s[i + k]))) return i + k;
      }
    }
    i += 16;
  }
  return find_trigger_scalar(s, i, n);
#else
  return find_trigger_scalar(s, pos, n);
#endif
}

}  // namespace bvm_pii_simd

#endif  // BVM_PII_SIMD_SCAN_HPP
