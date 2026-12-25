#ifndef BVM_MLKEM_NTT_HPP
#define BVM_MLKEM_NTT_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace bvm_keccak {
struct Sponge {
  uint64_t s[25]{};
  size_t rate = 136;
  size_t pos = 0;
};
void absorb(Sponge& sp, const uint8_t* data, size_t len);
void finalize(Sponge& sp, uint8_t dom);
void squeeze(Sponge& sp, uint8_t* out, size_t out_len);
}  // namespace bvm_keccak

namespace bvm_mlkem {

static constexpr int32_t kQ = 3329;
static constexpr size_t kN = 256;
static constexpr size_t kK = 3;

struct Poly {
  int16_t c[kN]{};
};

struct PolyVec {
  Poly v[kK]{};
};

constexpr uint8_t br7(uint8_t x) {
  uint8_t r = 0;
  for (int i = 0; i < 7; ++i) {
    r = static_cast<uint8_t>((r << 1) | (x & 1u));
    x >>= 1;
  }
  return r;
}

constexpr int32_t pow_mod_q(int32_t base, int32_t exp) {
  int32_t res = 1;
  int32_t b = base % kQ;
  while (exp > 0) {
    if (exp & 1) res = (res * b) % kQ;
    b = (b * b) % kQ;
    exp >>= 1;
  }
  return res;
}

constexpr std::array<int16_t, 128> make_zetas() {
  std::array<int16_t, 128> z{};
  for (size_t i = 0; i < 128; ++i) {
    z[i] = static_cast<int16_t>(pow_mod_q(17, br7(static_cast<uint8_t>(i))));
  }
  return z;
}

constexpr std::array<int16_t, 128> make_gammas() {
  std::array<int16_t, 128> g{};
  for (size_t i = 0; i < 128; ++i) {
    g[i] = static_cast<int16_t>(pow_mod_q(17, 2 * br7(static_cast<uint8_t>(i)) + 1));
  }
  return g;
}

static constexpr auto kZetas = make_zetas();
static constexpr auto kGammas = make_gammas();

// Constant-time reduction of x in [0, 2^25) to [0, 3328].
inline int16_t barrett_mod_q(uint32_t x) {
  const uint32_t t = static_cast<uint32_t>((static_cast<uint64_t>(x) * 20159ULL) >> 26);
  int32_t r = static_cast<int32_t>(x) - static_cast<int32_t>(t) * kQ;
  r -= kQ;
  r += (r >> 31) & kQ;
  r += (r >> 31) & kQ;
  return static_cast<int16_t>(r);
}

inline int16_t csubq(int32_t a) {
  a -= kQ;
  a += (a >> 31) & kQ;
  return static_cast<int16_t>(a);
}

inline int16_t caddq(int32_t a) {
  a += (a >> 31) & kQ;
  return static_cast<int16_t>(a);
}

inline int16_t mul_q(int32_t a, int32_t b) {
  return barrett_mod_q(static_cast<uint32_t>(a * b));
}

inline void ntt(Poly& p) {
  size_t k = 1;
  for (size_t len = 128; len >= 2; len >>= 1) {
    for (size_t start = 0; start < 256; start += 2 * len) {
      const int32_t zeta = kZetas[k++];
      for (size_t j = start; j < start + len; ++j) {
        const int32_t t = mul_q(zeta, p.c[j + len]);
        p.c[j + len] = caddq(p.c[j] - t);
        p.c[j] = csubq(p.c[j] + t);
      }
    }
  }
}

inline void inv_ntt(Poly& p) {
  size_t k = 127;
  for (size_t len = 2; len <= 128; len <<= 1) {
    for (size_t start = 0; start < 256; start += 2 * len) {
      const int32_t zeta = kZetas[k--];
      for (size_t j = start; j < start + len; ++j) {
        const int32_t t = p.c[j];
        p.c[j] = csubq(t + p.c[j + len]);
        p.c[j + len] = mul_q(zeta, caddq(p.c[j + len] - t));
      }
    }
  }
  for (size_t j = 0; j < 256; ++j) p.c[j] = mul_q(p.c[j], 3303);
}

inline void basemul_add(Poly& r, const Poly& a, const Poly& b) {
  for (size_t i = 0; i < 128; ++i) {
    const int32_t a0 = a.c[2 * i], a1 = a.c[2 * i + 1];
    const int32_t b0 = b.c[2 * i], b1 = b.c[2 * i + 1];
    const int32_t g = kGammas[i];
    const int32_t c0 = barrett_mod_q(static_cast<uint32_t>(a0 * b0 + mul_q(a1, b1) * g));
    const int32_t c1 = barrett_mod_q(static_cast<uint32_t>(a0 * b1 + a1 * b0));
    r.c[2 * i] = csubq(r.c[2 * i] + c0);
    r.c[2 * i + 1] = csubq(r.c[2 * i + 1] + c1);
  }
}

inline void poly_add(Poly& r, const Poly& a, const Poly& b) {
  for (size_t i = 0; i < kN; ++i) r.c[i] = csubq(a.c[i] + b.c[i]);
}

inline void poly_sub(Poly& r, const Poly& a, const Poly& b) {
  for (size_t i = 0; i < kN; ++i) r.c[i] = caddq(a.c[i] - b.c[i]);
}

inline uint16_t compress_d(int16_t x, uint32_t d) {
  const uint32_t u = static_cast<uint32_t>(x);
  const uint64_t num = (static_cast<uint64_t>(u) << d) + 1664ULL;
  return static_cast<uint16_t>(((num * 1290168ULL) >> 32) & ((1u << d) - 1u));
}

inline int16_t decompress_d(uint16_t y, uint32_t d) {
  return static_cast<int16_t>((static_cast<uint32_t>(y) * 3329u + (1u << (d - 1u))) >> d);
}

inline void encode_12(uint8_t out[384], const Poly& p) {
  for (size_t i = 0; i < 128; ++i) {
    const uint16_t c0 = static_cast<uint16_t>(p.c[2 * i]);
    const uint16_t c1 = static_cast<uint16_t>(p.c[2 * i + 1]);
    out[3 * i + 0] = static_cast<uint8_t>(c0 & 0xffu);
    out[3 * i + 1] = static_cast<uint8_t>((c0 >> 8) | ((c1 & 0x0fu) << 4));
    out[3 * i + 2] = static_cast<uint8_t>(c1 >> 4);
  }
}

inline void decode_12(Poly& p, const uint8_t in[384]) {
  for (size_t i = 0; i < 128; ++i) {
    const uint16_t c0 = static_cast<uint16_t>(in[3 * i + 0]) |
                        (static_cast<uint16_t>(in[3 * i + 1] & 0x0fu) << 8);
    const uint16_t c1 = static_cast<uint16_t>(in[3 * i + 1] >> 4) |
                        (static_cast<uint16_t>(in[3 * i + 2]) << 4);
    p.c[2 * i] = static_cast<int16_t>(c0);
    p.c[2 * i + 1] = static_cast<int16_t>(c1);
  }
}

inline void encode_compressed(uint8_t* out, const Poly& p, uint32_t d) {
  const size_t nbytes = 32u * d;
  std::memset(out, 0, nbytes);
  size_t bit = 0;
  for (size_t i = 0; i < kN; ++i) {
    uint16_t v = compress_d(p.c[i], d);
    for (uint32_t b = 0; b < d; ++b) {
      out[bit >> 3] |= static_cast<uint8_t>(((v >> b) & 1u) << (bit & 7u));
      ++bit;
    }
  }
}

inline void decode_compressed(Poly& p, const uint8_t* in, uint32_t d) {
  size_t bit = 0;
  for (size_t i = 0; i < kN; ++i) {
    uint16_t v = 0;
    for (uint32_t b = 0; b < d; ++b) {
      v |= static_cast<uint16_t>(((in[bit >> 3] >> (bit & 7u)) & 1u) << b);
      ++bit;
    }
    p.c[i] = decompress_d(v, d);
  }
}

inline void sample_cbd2(Poly& p, const uint8_t buf[128]) {
  for (size_t i = 0; i < 64; ++i) {
    uint32_t t = static_cast<uint32_t>(buf[2 * i]) | (static_cast<uint32_t>(buf[2 * i + 1]) << 8);
    uint32_t d = (t & 0x5555u) + ((t >> 1) & 0x5555u);
    for (size_t j = 0; j < 4; ++j) {
      const int32_t a = static_cast<int32_t>((d >> (4 * j)) & 0x3u);
      const int32_t b = static_cast<int32_t>((d >> (4 * j + 2)) & 0x3u);
      p.c[4 * i + j] = caddq(a - b);
    }
  }
}

}  // namespace bvm_mlkem

#endif  // BVM_MLKEM_NTT_HPP
