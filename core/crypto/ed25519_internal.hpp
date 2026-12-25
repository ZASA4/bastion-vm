#ifndef BVM_ED25519_INTERNAL_HPP
#define BVM_ED25519_INTERNAL_HPP

#include "bvm_crypto.h"
#include "crypto/ed25519_fe.hpp"

#include <cstring>
#include <mutex>
#include <vector>

namespace bvm_ed_int {

using bvm_ed::Fe;
using bvm_ed::Point;
using bvm_ed::u128;

constexpr uint64_t SC_L[4] = {
  0x5812631a5cf5d3edULL,
  0x14def9dea2f79cd6ULL,
  0x0000000000000000ULL,
  0x1000000000000000ULL
};

inline bool sc_is_canonical(const uint8_t s[32]) {
  uint64_t v[4]{};
  for (int i = 0; i < 4; ++i) v[i] = bvm_ed::load_le64(s + i * 8);
  for (int i = 3; i >= 0; --i) {
    if (v[i] < SC_L[i]) return true;
    if (v[i] > SC_L[i]) return false;
  }
  return false;
}

inline void sc_sub_L_if_ge(uint64_t x[5]) {
  bool ge = (x[4] > 0);
  if (!ge) {
    ge = true;
    for (int i = 3; i >= 0; --i) {
      if (x[i] < SC_L[i]) { ge = false; break; }
      if (x[i] > SC_L[i]) { ge = true; break; }
    }
  }
  if (!ge) return;
  __int128 borrow = 0;
  for (int i = 0; i < 4; ++i) {
    __int128 d = static_cast<__int128>(x[i]) - static_cast<__int128>(SC_L[i]) - borrow;
    if (d < 0) { d += (static_cast<__int128>(1) << 64); borrow = 1; }
    else { borrow = 0; }
    x[i] = static_cast<uint64_t>(d);
  }
  x[4] = static_cast<uint64_t>(static_cast<__int128>(x[4]) - borrow);
}

inline void sc_reduce(uint8_t out[32], const uint8_t in[64]) {
  uint64_t acc[5]{};
  for (int bit = 511; bit >= 0; --bit) {
    uint64_t carry = 0;
    for (int i = 0; i < 5; ++i) {
      uint64_t nc = acc[i] >> 63;
      acc[i] = (acc[i] << 1) | carry;
      carry = nc;
    }
    acc[0] |= (in[bit >> 3] >> (bit & 7)) & 1u;
    sc_sub_L_if_ge(acc);
  }
  for (int i = 0; i < 4; ++i) std::memcpy(out + i * 8, &acc[i], 8);
}

inline void sc_muladd(uint8_t out[32], const uint8_t a[32],
                      const uint8_t b[32], const uint8_t c[32]) {
  uint64_t av[4]{}, bv[4]{}, cv[4]{}, prod[8]{};
  for (int i = 0; i < 4; ++i) {
    av[i] = bvm_ed::load_le64(a + i * 8);
    bv[i] = bvm_ed::load_le64(b + i * 8);
    cv[i] = bvm_ed::load_le64(c + i * 8);
  }
  for (int i = 0; i < 4; ++i) {
    u128 carry = 0;
    for (int j = 0; j < 4; ++j) {
      u128 cur = static_cast<u128>(prod[i + j]) + static_cast<u128>(av[i]) * bv[j] + carry;
      prod[i + j] = static_cast<uint64_t>(cur);
      carry = cur >> 64;
    }
    prod[i + 4] = static_cast<uint64_t>(carry);
  }
  u128 carry = 0;
  for (int i = 0; i < 4; ++i) {
    u128 cur = static_cast<u128>(prod[i]) + cv[i] + carry;
    prod[i] = static_cast<uint64_t>(cur);
    carry = cur >> 64;
  }
  for (int i = 4; i < 8; ++i) {
    u128 cur = static_cast<u128>(prod[i]) + carry;
    prod[i] = static_cast<uint64_t>(cur);
    carry = cur >> 64;
  }
  uint8_t wide[64]{};
  for (int i = 0; i < 8; ++i) std::memcpy(wide + i * 8, &prod[i], 8);
  sc_reduce(out, wide);
}

inline Point pt_double(const Point& p) {
  Fe a = bvm_ed::fe_sq(p.x);
  Fe b = bvm_ed::fe_sq(p.y);
  Fe c = bvm_ed::fe_sq(p.z);
  c = bvm_ed::fe_add(c, c);
  Fe h = bvm_ed::fe_add(a, b);
  Fe e = bvm_ed::fe_sub(h, bvm_ed::fe_sq(bvm_ed::fe_add(p.x, p.y)));
  Fe g = bvm_ed::fe_sub(a, b);
  Fe f = bvm_ed::fe_add(c, g);
  return Point{bvm_ed::fe_mul(e, f), bvm_ed::fe_mul(g, h),
               bvm_ed::fe_mul(f, g), bvm_ed::fe_mul(e, h)};
}

inline Point pt_neg(const Point& p) {
  return Point{bvm_ed::fe_neg(p.x), p.y, p.z, bvm_ed::fe_neg(p.t)};
}

inline bool is_small_order(const Point& p) {
  Point q = pt_double(pt_double(pt_double(p)));
  return bvm_ed::fe_is_zero(q.x);
}

inline void hash_k(uint8_t k[32], const uint8_t r[32], const uint8_t pk[32],
                   const uint8_t* msg, size_t msg_len) {
  std::vector<uint8_t> buf;
  buf.reserve(64 + msg_len);
  buf.insert(buf.end(), r, r + 32);
  buf.insert(buf.end(), pk, pk + 32);
  if (msg_len > 0 && msg != nullptr) buf.insert(buf.end(), msg, msg + msg_len);
  uint8_t h[64]{};
  bvm_sha512(buf.data(), buf.size(), h);
  sc_reduce(k, h);
  bvm_secure_zero(h, sizeof(h));
}

struct BaseTable {
  Point win[64][8];
  Point top;
  BaseTable() {
    Point cur = bvm_ed::pt_base();
    for (int i = 0; i < 64; ++i) {
      win[i][0] = cur;
      for (int j = 1; j < 8; ++j) win[i][j] = bvm_ed::pt_add(win[i][j - 1], cur);
      cur = pt_double(pt_double(pt_double(pt_double(cur))));
    }
    top = cur;
  }
};

inline const BaseTable& base_table() {
  static const BaseTable tbl;
  return tbl;
}

// Signed 4-bit windowed basepoint multiplication using precomputed table.
inline Point pt_base_mul(const uint8_t s[32]) {
  const BaseTable& tbl = base_table();
  Point r = bvm_ed::pt_zero();
  int carry = 0;
  for (int i = 0; i < 64; ++i) {
    int nib = static_cast<int>((s[i >> 1] >> ((i & 1) * 4)) & 0x0fu) + carry;
    carry = 0;
    if (nib > 8) { nib -= 16; carry = 1; }
    if (nib > 0) {
      r = bvm_ed::pt_add(r, tbl.win[i][nib - 1]);
    } else if (nib < 0) {
      r = bvm_ed::pt_add(r, pt_neg(tbl.win[i][-nib - 1]));
    }
  }
  if (carry != 0) r = bvm_ed::pt_add(r, tbl.top);
  return r;
}

inline Point pt_straus_neg_mul(const uint8_t k[32], const Point& a) {
  Point at[16];
  at[0] = bvm_ed::pt_zero();
  Point neg_a = pt_neg(a);
  for (int i = 1; i < 16; ++i) at[i] = bvm_ed::pt_add(at[i - 1], neg_a);
  Point r = bvm_ed::pt_zero();
  for (int i = 63; i >= 0; --i) {
    if (i != 63) r = pt_double(pt_double(pt_double(pt_double(r))));
    uint8_t kn = (k[i >> 1] >> ((i & 1) * 4)) & 0x0fu;
    if (kn != 0) r = bvm_ed::pt_add(r, at[kn]);
  }
  return r;
}

}  // namespace bvm_ed_int

#endif  // BVM_ED25519_INTERNAL_HPP
