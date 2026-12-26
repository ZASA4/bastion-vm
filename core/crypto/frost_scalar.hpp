#ifndef BVM_FROST_SCALAR_HPP
#define BVM_FROST_SCALAR_HPP

#include "bvm_crypto.h"
#include "crypto/ed25519_internal.hpp"

#include <cstring>

namespace bvm_frost_sc {

using bvm_ed_int::SC_L;

inline void sc_add(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
  uint8_t one[32]{}; one[0] = 1u;
  bvm_ed_int::sc_muladd(out, a, one, b);
}

inline void sc_mul(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
  uint8_t zero[32]{};
  bvm_ed_int::sc_muladd(out, a, b, zero);
}

inline void sc_neg(uint8_t out[32], const uint8_t a[32]) {
  uint8_t ared[32]{}, wide[64]{};
  std::memcpy(wide, a, 32);
  bvm_ed_int::sc_reduce(ared, wide);
  bool is_zero = true;
  for (int i = 0; i < 32; ++i) if (ared[i] != 0u) { is_zero = false; break; }
  if (is_zero) { std::memset(out, 0, 32); return; }
  uint64_t av[4]{}, rv[4]{};
  for (int i = 0; i < 4; ++i) av[i] = bvm_ed::load_le64(ared + i * 8);
  __int128 borrow = 0;
  for (int i = 0; i < 4; ++i) {
    __int128 d = static_cast<__int128>(SC_L[i]) - static_cast<__int128>(av[i]) - borrow;
    if (d < 0) { d += (static_cast<__int128>(1) << 64); borrow = 1; } else { borrow = 0; }
    rv[i] = static_cast<uint64_t>(d);
  }
  for (int i = 0; i < 4; ++i) std::memcpy(out + i * 8, &rv[i], 8);
}

inline void sc_sub(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
  uint8_t nb[32]{};
  sc_neg(nb, b);
  sc_add(out, a, nb);
}

inline void sc_from_u64(uint8_t out[32], uint64_t v) {
  std::memset(out, 0, 32);
  std::memcpy(out, &v, 8);
}

// Compute a^(L-2) mod L using square-and-multiply (L-2 is public).
inline void sc_inv(uint8_t out[32], const uint8_t a[32]) {
  static const uint64_t LM2[4] = {
    SC_L[0] - 2ULL, SC_L[1], SC_L[2], SC_L[3]
  };
  uint8_t res[32]{}, base[32]{};
  res[0] = 1u;
  std::memcpy(base, a, 32);
  for (int limb = 0; limb < 4; ++limb) {
    for (int bit = 0; bit < 64; ++bit) {
      if ((LM2[limb] >> bit) & 1ULL) sc_mul(res, res, base);
      sc_mul(base, base, base);
    }
  }
  std::memcpy(out, res, 32);
}

inline void sc_hash_seed(const uint8_t seed[32], const char* tag, uint32_t idx, uint8_t out[32]) {
  uint8_t buf[64]{}, h[64]{};
  std::memcpy(buf, seed, 32);
  const size_t tl = std::strlen(tag);
  std::memcpy(buf + 32, tag, tl < 24u ? tl : 24u);
  std::memcpy(buf + 56, &idx, 4);
  bvm_sha512(buf, sizeof(buf), h);
  bvm_ed_int::sc_reduce(out, h);
  bvm_secure_zero(h, sizeof(h));
}

inline bvm_ed::Point pt_mul(const uint8_t s[32], const bvm_ed::Point& p) {
  return bvm_ed_int::pt_neg(bvm_ed_int::pt_straus_neg_mul(s, p));
}

inline void lagrange_coeff(uint8_t out[32], uint8_t i_id, const uint8_t* ids, size_t count) {
  uint8_t num[32]{}, den[32]{};
  num[0] = 1u; den[0] = 1u;
  uint8_t si[32]{}; sc_from_u64(si, i_id);
  for (size_t k = 0; k < count; ++k) {
    if (ids[k] == i_id) continue;
    uint8_t sj[32]{}, diff[32]{};
    sc_from_u64(sj, ids[k]);
    sc_mul(num, num, sj);
    sc_sub(diff, sj, si);
    sc_mul(den, den, diff);
  }
  uint8_t inv[32]{};
  sc_inv(inv, den);
  sc_mul(out, num, inv);
}

}  // namespace bvm_frost_sc

#endif  // BVM_FROST_SCALAR_HPP
