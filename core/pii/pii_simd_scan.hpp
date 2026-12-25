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

inline bool is_candidate_scalar(const char* s, size_t i, size_t n) {
  const unsigned char c = static_cast<unsigned char>(s[i]);
  if ((c >= '0' && c <= '9') || c == '@' || c == '+') return true;
  if (i + 1 >= n) return false;
  const unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
  if (c >= 'A' && c <= 'Z' && c1 >= 'A' && c1 <= 'Z') return true;
  return (c == 's' && c1 == 'k') || (c == 'e' && c1 == 'y') ||
         (c == 'g' && c1 == 'h') || (c == 'x' && c1 == 'o') ||
         (c == '-' && c1 == '-');
}

inline size_t find_trigger_scalar(const char* s, size_t pos, size_t n) {
  for (size_t i = pos; i < n; ++i) {
    if (is_trigger_scalar(static_cast<unsigned char>(s[i]))) return i;
  }
  return n;
}

inline size_t find_candidate_scalar(const char* s, size_t pos, size_t n) {
  for (size_t i = pos; i < n; ++i) {
    if (is_candidate_scalar(s, i, n)) return i;
  }
  return n;
}

#ifdef BVM_USE_NEON_PII
inline uint8x16_t neon_trig_mask16(uint8x16_t v) {
  const uint8x16_t m_dig = vandq_u8(vcgeq_u8(v, vdupq_n_u8('0')), vcleq_u8(v, vdupq_n_u8('9')));
  const uint8x16_t m_up = vandq_u8(vcgeq_u8(v, vdupq_n_u8('A')), vcleq_u8(v, vdupq_n_u8('Z')));
  const uint8x16_t m_tok = vorrq_u8(vorrq_u8(vceqq_u8(v, vdupq_n_u8('e')), vceqq_u8(v, vdupq_n_u8('s'))),
                                    vorrq_u8(vceqq_u8(v, vdupq_n_u8('g')), vceqq_u8(v, vdupq_n_u8('x'))));
  const uint8x16_t m_sym = vorrq_u8(vceqq_u8(v, vdupq_n_u8('@')), vceqq_u8(v, vdupq_n_u8('+')));
  return vorrq_u8(vorrq_u8(m_dig, m_up), vorrq_u8(m_tok, m_sym));
}

inline uint8x16_t neon_cand_mask16(uint8x16_t v, uint8x16_t vn) {
  const uint8x16_t cA = vdupq_n_u8('A');
  const uint8x16_t cZ = vdupq_n_u8('Z');
  const uint8x16_t m_dig = vandq_u8(vcgeq_u8(v, vdupq_n_u8('0')), vcleq_u8(v, vdupq_n_u8('9')));
  const uint8x16_t m_sym = vorrq_u8(vceqq_u8(v, vdupq_n_u8('@')), vceqq_u8(v, vdupq_n_u8('+')));
  const uint8x16_t m_up0 = vandq_u8(vcgeq_u8(v, cA), vcleq_u8(v, cZ));
  const uint8x16_t m_up1 = vandq_u8(vcgeq_u8(vn, cA), vcleq_u8(vn, cZ));
  const uint8x16_t m_sk = vandq_u8(vceqq_u8(v, vdupq_n_u8('s')), vceqq_u8(vn, vdupq_n_u8('k')));
  const uint8x16_t m_ey = vandq_u8(vceqq_u8(v, vdupq_n_u8('e')), vceqq_u8(vn, vdupq_n_u8('y')));
  const uint8x16_t m_gh = vandq_u8(vceqq_u8(v, vdupq_n_u8('g')), vceqq_u8(vn, vdupq_n_u8('h')));
  const uint8x16_t m_xo = vandq_u8(vceqq_u8(v, vdupq_n_u8('x')), vceqq_u8(vn, vdupq_n_u8('o')));
  const uint8x16_t m_dd = vandq_u8(vceqq_u8(v, vdupq_n_u8('-')), vceqq_u8(vn, vdupq_n_u8('-')));
  const uint8x16_t m_p2 = vorrq_u8(vorrq_u8(vorrq_u8(m_sk, m_ey), vorrq_u8(m_gh, m_xo)), m_dd);
  return vorrq_u8(vorrq_u8(m_dig, m_sym), vorrq_u8(vandq_u8(m_up0, m_up1), m_p2));
}
#endif

// 64-bit SWAR helper for portable x86_64 fast scan (checks '@' / '+' / high-bit-free digits).
inline size_t find_trigger_swar(const char* s, size_t pos, size_t n) {
  constexpr uint64_t kRep = 0x0101010101010101ULL;
  constexpr uint64_t kHi = 0x8080808080808080ULL;
  auto eq_byte = [](uint64_t w, uint64_t c) -> uint64_t {
    const uint64_t x = w ^ (kRep * c);
    return (((x & ~kHi) + 0x7f7f7f7f7f7f7f7fULL) | x) & kHi;  // 0x80 where byte != c
  };
  auto in_range = [](uint64_t w, uint64_t lo, uint64_t hi) -> uint64_t {
    const uint64_t w_lo = w | kHi;
    const uint64_t ge = (w_lo - kRep * lo) & kHi;
    const uint64_t le = ~((w_lo - kRep * (hi + 1ULL)) & kHi);
    return ge & le & ~w & kHi;
  };
  size_t i = pos;
  while (i + 8 <= n) {
    uint64_t w = 0;
    for (int k = 0; k < 8; ++k) {
      w |= static_cast<uint64_t>(static_cast<unsigned char>(s[i + k])) << (k * 8);
    }
    const uint64_t eq_hit = (~eq_byte(w, '@') | ~eq_byte(w, '+') |
                             ~eq_byte(w, 'e') | ~eq_byte(w, 's') |
                             ~eq_byte(w, 'g') | ~eq_byte(w, 'x')) & kHi;
    if ((eq_hit | in_range(w, '0', '9') | in_range(w, 'A', 'Z')) != 0) {
      for (size_t k = 0; k < 8; ++k) {
        if (is_trigger_scalar(static_cast<unsigned char>(s[i + k]))) return i + k;
      }
    }
    i += 8;
  }
  return find_trigger_scalar(s, i, n);
}

inline size_t find_trigger(const char* s, size_t pos, size_t n) {
#ifdef BVM_USE_NEON_PII
  size_t i = pos;
  while (i + 64 <= n) {
    const uint8_t* p = reinterpret_cast<const uint8_t*>(s + i);
    const uint8x16_t m0 = neon_trig_mask16(vld1q_u8(p));
    const uint8x16_t m1 = neon_trig_mask16(vld1q_u8(p + 16));
    const uint8x16_t m2 = neon_trig_mask16(vld1q_u8(p + 32));
    const uint8x16_t m3 = neon_trig_mask16(vld1q_u8(p + 48));
    const uint8x16_t acc = vorrq_u8(vorrq_u8(m0, m1), vorrq_u8(m2, m3));
    if (vmaxvq_u8(acc) != 0) {
      for (size_t k = 0; k < 64; ++k) {
        if (is_trigger_scalar(static_cast<unsigned char>(s[i + k]))) return i + k;
      }
    }
    i += 64;
  }
  while (i + 16 <= n) {
    const uint8x16_t m = neon_trig_mask16(vld1q_u8(reinterpret_cast<const uint8_t*>(s + i)));
    if (vmaxvq_u8(m) != 0) {
      for (size_t k = 0; k < 16; ++k) {
        if (is_trigger_scalar(static_cast<unsigned char>(s[i + k]))) return i + k;
      }
    }
    i += 16;
  }
  return find_trigger_scalar(s, i, n);
#else
  return find_trigger_swar(s, pos, n);
#endif
}

inline size_t find_candidate(const char* s, size_t pos, size_t n) {
#ifdef BVM_USE_NEON_PII
  size_t i = pos;
  while (i + 65 <= n) {
    const uint8_t* p = reinterpret_cast<const uint8_t*>(s + i);
    const uint8x16_t v0 = vld1q_u8(p);
    const uint8x16_t v1 = vld1q_u8(p + 16);
    const uint8x16_t v2 = vld1q_u8(p + 32);
    const uint8x16_t v3 = vld1q_u8(p + 48);
    const uint8x16_t v4 = vld1q_u8(p + 49);
    const uint8x16_t m0 = neon_cand_mask16(v0, vextq_u8(v0, v1, 1));
    const uint8x16_t m1 = neon_cand_mask16(v1, vextq_u8(v1, v2, 1));
    const uint8x16_t m2 = neon_cand_mask16(v2, vextq_u8(v2, v3, 1));
    const uint8x16_t m3 = neon_cand_mask16(v3, v4);
    const uint8x16_t acc = vorrq_u8(vorrq_u8(m0, m1), vorrq_u8(m2, m3));
    if (vmaxvq_u8(acc) != 0) {
      size_t base = i;
      if (vmaxvq_u8(m0) == 0) {
        if (vmaxvq_u8(m1) != 0) base = i + 16;
        else if (vmaxvq_u8(m2) != 0) base = i + 32;
        else base = i + 48;
      }
      for (size_t k = 0; k < 16; ++k) {
        if (is_candidate_scalar(s, base + k, n)) return base + k;
      }
    }
    i += 64;
  }
  while (i + 17 <= n) {
    const uint8_t* p = reinterpret_cast<const uint8_t*>(s + i);
    const uint8x16_t v0 = vld1q_u8(p);
    const uint8x16_t vn = vld1q_u8(p + 1);
    const uint8x16_t m0 = neon_cand_mask16(v0, vn);
    if (vmaxvq_u8(m0) != 0) {
      for (size_t k = 0; k < 16; ++k) {
        if (is_candidate_scalar(s, i + k, n)) return i + k;
      }
    }
    i += 16;
  }
  return find_candidate_scalar(s, i, n);
#else
  return find_candidate_scalar(s, pos, n);
#endif
}

}  // namespace bvm_pii_simd

#endif  // BVM_PII_SIMD_SCAN_HPP
