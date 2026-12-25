#ifndef BVM_POLY1305_FAST_HPP
#define BVM_POLY1305_FAST_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>

#if !defined(__SIZEOF_INT128__)
#include "crypto/poly1305.hpp"
namespace bvm_poly_fast {
using Poly1305Fast = bvm_poly::Poly1305;
using bvm_poly::load_le32;
using bvm_poly::store_le32;
using bvm_poly::store_le64;
}
#else

namespace bvm_poly_fast {

using u128 = unsigned __int128;

inline uint32_t load_le32(const uint8_t* p) {
  uint32_t v = 0;
  std::memcpy(&v, p, 4);
  return v;
}

inline uint64_t load_le64(const uint8_t* p) {
  uint64_t v = 0;
  std::memcpy(&v, p, 8);
  return v;
}

inline void store_le32(uint8_t* p, uint32_t v) { std::memcpy(p, &v, 4); }
inline void store_le64(uint8_t* p, uint64_t v) { std::memcpy(p, &v, 8); }

// 3-limb Radix-2^44 (44, 44, 42 bits) constant-time Poly1305 over GF(2^130 - 5).
struct Poly1305Fast {
  static constexpr uint64_t M44 = 0x00000fffffffffffULL;
  static constexpr uint64_t M42 = 0x000003ffffffffffULL;

  uint64_t r0 = 0, r1 = 0, r2 = 0;
  uint64_t s1 = 0, s2 = 0;
  uint64_t h0 = 0, h1 = 0, h2 = 0;
  uint64_t pad0 = 0, pad1 = 0;

  explicit Poly1305Fast(const uint8_t key[32]) {
    const uint64_t t0 = load_le64(key + 0);
    const uint64_t t1 = load_le64(key + 8);
    r0 = t0 & 0x00000ffc0fffffffULL;
    r1 = ((t0 >> 44) | (t1 << 20)) & 0x00000fffffc0ffffULL;
    r2 = (t1 >> 24) & 0x0000000ffffffc0fULL;
    s1 = r1 * 20ULL;
    s2 = r2 * 20ULL;
    pad0 = load_le64(key + 16);
    pad1 = load_le64(key + 24);
  }

  inline void block(const uint8_t m[16], uint64_t hibit) {
    const uint64_t m0 = load_le64(m + 0);
    const uint64_t m1 = load_le64(m + 8);
    h0 += m0 & M44;
    h1 += ((m0 >> 44) | (m1 << 20)) & M44;
    h2 += (m1 >> 24) | (hibit << 40);

    u128 d0 = static_cast<u128>(h0) * r0 + static_cast<u128>(h1) * s2 +
              static_cast<u128>(h2) * s1;
    u128 d1 = static_cast<u128>(h0) * r1 + static_cast<u128>(h1) * r0 +
              static_cast<u128>(h2) * s2;
    u128 d2 = static_cast<u128>(h0) * r2 + static_cast<u128>(h1) * r1 +
              static_cast<u128>(h2) * r0;

    uint64_t c = static_cast<uint64_t>(d0 >> 44);
    h0 = static_cast<uint64_t>(d0) & M44;
    d1 += c;
    c = static_cast<uint64_t>(d1 >> 44);
    h1 = static_cast<uint64_t>(d1) & M44;
    d2 += c;
    c = static_cast<uint64_t>(d2 >> 42);
    h2 = static_cast<uint64_t>(d2) & M42;
    h0 += c * 5ULL;
    c = h0 >> 44;
    h0 &= M44;
    h1 += c;
  }

  void update_padded(const uint8_t* p, size_t n) {
    if (n == 0 || p == nullptr) return;
    const uint64_t lr0 = r0, lr1 = r1, lr2 = r2, ls1 = s1, ls2 = s2;
    uint64_t lh0 = h0, lh1 = h1, lh2 = h2;
    size_t off = 0;
    while (off + 16 <= n) {
      const uint64_t m0 = load_le64(p + off);
      const uint64_t m1 = load_le64(p + off + 8);
      lh0 += m0 & M44;
      lh1 += ((m0 >> 44) | (m1 << 20)) & M44;
      lh2 += (m1 >> 24) | (1ULL << 40);
      u128 d0 = static_cast<u128>(lh0) * lr0 + static_cast<u128>(lh1) * ls2 +
                static_cast<u128>(lh2) * ls1;
      u128 d1 = static_cast<u128>(lh0) * lr1 + static_cast<u128>(lh1) * lr0 +
                static_cast<u128>(lh2) * ls2;
      u128 d2 = static_cast<u128>(lh0) * lr2 + static_cast<u128>(lh1) * lr1 +
                static_cast<u128>(lh2) * lr0;
      uint64_t c = static_cast<uint64_t>(d0 >> 44);
      lh0 = static_cast<uint64_t>(d0) & M44;
      d1 += c;
      c = static_cast<uint64_t>(d1 >> 44);
      lh1 = static_cast<uint64_t>(d1) & M44;
      d2 += c;
      c = static_cast<uint64_t>(d2 >> 42);
      lh2 = static_cast<uint64_t>(d2) & M42;
      lh0 += c * 5ULL;
      c = lh0 >> 44;
      lh0 &= M44;
      lh1 += c;
      off += 16;
    }
    h0 = lh0; h1 = lh1; h2 = lh2;
    if (off < n) {
      uint8_t tail[16]{};
      std::memcpy(tail, p + off, n - off);
      block(tail, 1ULL);
    }
  }

  void finish(uint8_t tag[16]) {
    uint64_t c = h1 >> 44; h1 &= M44; h2 += c;
    c = h2 >> 42; h2 &= M42; h0 += c * 5ULL;
    c = h0 >> 44; h0 &= M44; h1 += c;
    c = h1 >> 44; h1 &= M44; h2 += c;
    c = h2 >> 42; h2 &= M42; h0 += c * 5ULL;
    c = h0 >> 44; h0 &= M44; h1 += c;

    uint64_t g0 = h0 + 5ULL; c = g0 >> 44; g0 &= M44;
    uint64_t g1 = h1 + c; c = g1 >> 44; g1 &= M44;
    uint64_t g2 = h2 + c - (1ULL << 42);

    const uint64_t mask = (g2 >> 63) - 1ULL;
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);

    const uint64_t f0 = h0 | (h1 << 44);
    const uint64_t f1 = (h1 >> 20) | (h2 << 24);
    u128 acc = static_cast<u128>(f0) + pad0;
    store_le64(tag + 0, static_cast<uint64_t>(acc));
    acc = (acc >> 64) + static_cast<u128>(f1) + pad1;
    store_le64(tag + 8, static_cast<uint64_t>(acc));
  }
};

}  // namespace bvm_poly_fast

#endif  // defined(__SIZEOF_INT128__)
#endif  // BVM_POLY1305_FAST_HPP
