#ifndef BVM_MLDSA_NTT_HPP
#define BVM_MLDSA_NTT_HPP

#include <array>
#include <cstddef>
#include <cstdint>

namespace bvm_mldsa {

static constexpr int32_t kQ = 8380417;
static constexpr int32_t kQInv = 58728449;   // q^(-1) mod 2^32
static constexpr int32_t kD = 13;
static constexpr size_t kN = 256;
static constexpr size_t kK = 6;
static constexpr size_t kL = 5;
static constexpr int32_t kEta = 4;
static constexpr int32_t kTau = 49;
static constexpr int32_t kBeta = 196;
static constexpr int32_t kGamma1 = 524288;   // 2^19
static constexpr int32_t kGamma2 = 261888;   // (q-1)/32
static constexpr size_t kOmega = 55;
static constexpr int32_t kMontR2 = 2365951;  // 2^64 mod q

struct Poly {
  int32_t c[kN]{};
};

inline int32_t mont_reduce(int64_t a) {
  const int32_t t = static_cast<int32_t>(static_cast<uint32_t>(a) * static_cast<uint32_t>(kQInv));
  return static_cast<int32_t>((a - static_cast<int64_t>(t) * kQ) >> 32);
}

inline int32_t reduce32(int32_t a) {
  const int32_t t = (a + (1 << 22)) >> 23;
  return a - t * kQ;
}

inline int32_t caddq(int32_t a) {
  return a + ((a >> 31) & kQ);
}

inline int32_t freeze(int32_t a) {
  return caddq(reduce32(a));
}

constexpr int32_t pow_mod(int64_t base, int32_t exp) {
  int64_t res = 1;
  int64_t b = base % kQ;
  while (exp > 0) {
    if (exp & 1) res = (res * b) % kQ;
    b = (b * b) % kQ;
    exp >>= 1;
  }
  return static_cast<int32_t>(res);
}

constexpr uint8_t br8(uint8_t x) {
  uint8_t r = 0;
  for (int i = 0; i < 8; ++i) {
    r = static_cast<uint8_t>((r << 1) | (x & 1u));
    x >>= 1;
  }
  return r;
}

// Montgomery-domain zetas: zeta_i * 2^32 mod q, centered in (-q/2, q/2)
constexpr std::array<int32_t, 256> make_zetas() {
  std::array<int32_t, 256> z{};
  for (size_t i = 1; i < 256; ++i) {
    int64_t v = pow_mod(1753, br8(static_cast<uint8_t>(i)));
    v = (v << 32) % kQ;
    if (v > kQ / 2) v -= kQ;
    z[i] = static_cast<int32_t>(v);
  }
  return z;
}

static constexpr auto kZetas = make_zetas();

inline void ntt(Poly& p) {
  size_t k = 0;
  for (size_t len = 128; len > 0; len >>= 1) {
    for (size_t start = 0; start < kN; start += 2 * len) {
      const int32_t zeta = kZetas[++k];
      for (size_t j = start; j < start + len; ++j) {
        const int32_t t = mont_reduce(static_cast<int64_t>(zeta) * p.c[j + len]);
        p.c[j + len] = p.c[j] - t;
        p.c[j] = p.c[j] + t;
      }
    }
  }
}

inline void inv_ntt_tomont(Poly& p) {
  static constexpr int32_t kF = 41978;  // 2^64 / 256 mod q
  size_t k = 256;
  for (size_t len = 1; len < kN; len <<= 1) {
    for (size_t start = 0; start < kN; start += 2 * len) {
      const int32_t zeta = -kZetas[--k];
      for (size_t j = start; j < start + len; ++j) {
        const int32_t t = p.c[j];
        p.c[j] = t + p.c[j + len];
        p.c[j + len] = mont_reduce(static_cast<int64_t>(zeta) * (t - p.c[j + len]));
      }
    }
  }
  for (size_t j = 0; j < kN; ++j) {
    p.c[j] = mont_reduce(static_cast<int64_t>(kF) * p.c[j]);
  }
}

inline void poly_pointwise_mont(Poly& c, const Poly& a, const Poly& b) {
  for (size_t i = 0; i < kN; ++i) {
    c.c[i] = mont_reduce(static_cast<int64_t>(a.c[i]) * b.c[i]);
  }
}

inline void poly_add(Poly& r, const Poly& a, const Poly& b) {
  for (size_t i = 0; i < kN; ++i) r.c[i] = a.c[i] + b.c[i];
}
inline void poly_sub(Poly& r, const Poly& a, const Poly& b) {
  for (size_t i = 0; i < kN; ++i) r.c[i] = a.c[i] - b.c[i];
}
inline void poly_reduce(Poly& p) {
  for (size_t i = 0; i < kN; ++i) p.c[i] = reduce32(p.c[i]);
}
inline void poly_caddq(Poly& p) {
  for (size_t i = 0; i < kN; ++i) p.c[i] = caddq(p.c[i]);
}
inline void poly_shiftl(Poly& p) {
  for (size_t i = 0; i < kN; ++i) p.c[i] <<= kD;
}

inline void power2round(int32_t a, int32_t& a1, int32_t& a0) {
  const int32_t t = (a + (1 << (kD - 1)) - 1) >> kD;
  a0 = a - (t << kD);
  a1 = t;
}

inline void decompose(int32_t a, int32_t& a1, int32_t& a0) {
  // For gamma2 = (q-1)/32 = 261888: (a+127)>>7 * 1025 + (1<<21) >> 22
  a1 = (a + 127) >> 7;
  a1 = (a1 * 1025 + (1 << 21)) >> 22;
  a1 &= 15;
  a0 = a - a1 * 2 * kGamma2;
  a0 -= (((kQ - 1) / 2 - a0) >> 31) & kQ;
}

inline uint8_t make_hint(int32_t a0, int32_t a1) {
  if (a0 > kGamma2 || a0 < -kGamma2 || (a0 == -kGamma2 && a1 != 0)) return 1u;
  return 0u;
}

inline int32_t use_hint(int32_t a, uint8_t hint) {
  int32_t a1 = 0, a0 = 0;
  decompose(a, a1, a0);
  if (hint == 0u) return a1;
  if (a0 > 0) return (a1 + 1) & 15;
  return (a1 - 1) & 15;
}

inline bool poly_chknorm(const Poly& p, int32_t bound) {
  if (bound > (kQ - 1) / 8) return false;
  for (size_t i = 0; i < kN; ++i) {
    int32_t t = p.c[i] >> 31;
    t = p.c[i] - (t & (2 * p.c[i]));
    if (t >= bound) return false;
  }
  return true;
}

}  // namespace bvm_mldsa

#endif  // BVM_MLDSA_NTT_HPP
