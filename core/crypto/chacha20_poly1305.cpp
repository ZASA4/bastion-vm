#include "bvm_crypto.h"

#include <cstring>
#if defined(__aarch64__) || defined(__arm64__)
#include <arm_neon.h>
#define BVM_USE_NEON_CHACHA 1
#endif

namespace {

using u128 = unsigned __int128;

inline uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); }

inline uint32_t load_le32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
inline void store_le32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v); p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v >> 16); p[3] = static_cast<uint8_t>(v >> 24);
}
inline void store_le64(uint8_t* p, uint64_t v) {
  store_le32(p, static_cast<uint32_t>(v));
  store_le32(p + 4, static_cast<uint32_t>(v >> 32));
}

inline void qround(uint32_t s[16], int a, int b, int c, int d) {
  s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d], 16);
  s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b], 12);
  s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d], 8);
  s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b], 7);
}

void chacha20_block(const uint8_t key[32], uint32_t counter,
                    const uint8_t nonce[12], uint8_t out[64]) {
  uint32_t init[16]{};
  init[0] = 0x61707865u; init[1] = 0x3320646eu;
  init[2] = 0x79622d32u; init[3] = 0x6b206574u;
  for (int i = 0; i < 8; ++i) init[4 + i] = load_le32(key + i * 4);
  init[12] = counter;
  init[13] = load_le32(nonce);
  init[14] = load_le32(nonce + 4);
  init[15] = load_le32(nonce + 8);
  uint32_t x[16]{};
  std::memcpy(x, init, sizeof(x));
  for (int i = 0; i < 10; ++i) {
    qround(x, 0, 4, 8, 12); qround(x, 1, 5, 9, 13);
    qround(x, 2, 6, 10, 14); qround(x, 3, 7, 11, 15);
    qround(x, 0, 5, 10, 15); qround(x, 1, 6, 11, 12);
    qround(x, 2, 7, 8, 13); qround(x, 3, 4, 9, 14);
  }
  for (int i = 0; i < 16; ++i) store_le32(out + i * 4, x[i] + init[i]);
  bvm_secure_zero(x, sizeof(x));
  bvm_secure_zero(init, sizeof(init));
}

#ifdef BVM_USE_NEON_CHACHA
inline uint32x4_t neon_rotl16(uint32x4_t v) {
  return vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v)));
}
inline uint32x4_t neon_rotl12(uint32x4_t v) {
  return vorrq_u32(vshlq_n_u32(v, 12), vshrq_n_u32(v, 20));
}
inline uint32x4_t neon_rotl8(uint32x4_t v) {
  return vorrq_u32(vshlq_n_u32(v, 8), vshrq_n_u32(v, 24));
}
inline uint32x4_t neon_rotl7(uint32x4_t v) {
  return vorrq_u32(vshlq_n_u32(v, 7), vshrq_n_u32(v, 25));
}
inline void neon_qround(uint32x4_t s[16], int a, int b, int c, int d) {
  s[a] = vaddq_u32(s[a], s[b]); s[d] = neon_rotl16(veorq_u32(s[d], s[a]));
  s[c] = vaddq_u32(s[c], s[d]); s[b] = neon_rotl12(veorq_u32(s[b], s[c]));
  s[a] = vaddq_u32(s[a], s[b]); s[d] = neon_rotl8(veorq_u32(s[d], s[a]));
  s[c] = vaddq_u32(s[c], s[d]); s[b] = neon_rotl7(veorq_u32(s[b], s[c]));
}

void chacha20_xor_4blocks_neon(const uint8_t key[32], uint32_t ctr,
                               const uint8_t nonce[12],
                               const uint8_t* in, uint8_t* out) {
  uint32x4_t init[16];
  init[0] = vdupq_n_u32(0x61707865u); init[1] = vdupq_n_u32(0x3320646eu);
  init[2] = vdupq_n_u32(0x79622d32u); init[3] = vdupq_n_u32(0x6b206574u);
  for (int i = 0; i < 8; ++i) init[4 + i] = vdupq_n_u32(load_le32(key + i * 4));
  const uint32_t ctrs[4] = {ctr, ctr + 1u, ctr + 2u, ctr + 3u};
  init[12] = vld1q_u32(ctrs);
  init[13] = vdupq_n_u32(load_le32(nonce));
  init[14] = vdupq_n_u32(load_le32(nonce + 4));
  init[15] = vdupq_n_u32(load_le32(nonce + 8));
  uint32x4_t x[16];
  for (int i = 0; i < 16; ++i) x[i] = init[i];
  for (int i = 0; i < 10; ++i) {
    neon_qround(x, 0, 4, 8, 12); neon_qround(x, 1, 5, 9, 13);
    neon_qround(x, 2, 6, 10, 14); neon_qround(x, 3, 7, 11, 15);
    neon_qround(x, 0, 5, 10, 15); neon_qround(x, 1, 6, 11, 12);
    neon_qround(x, 2, 7, 8, 13); neon_qround(x, 3, 4, 9, 14);
  }
  for (int i = 0; i < 16; i += 4) {
    uint32x4_t v0 = vaddq_u32(x[i], init[i]);
    uint32x4_t v1 = vaddq_u32(x[i + 1], init[i + 1]);
    uint32x4_t v2 = vaddq_u32(x[i + 2], init[i + 2]);
    uint32x4_t v3 = vaddq_u32(x[i + 3], init[i + 3]);
    uint32x4x2_t t01 = vtrnq_u32(v0, v1);
    uint32x4x2_t t23 = vtrnq_u32(v2, v3);
    uint32x4_t rows[4] = {
      vcombine_u32(vget_low_u32(t01.val[0]), vget_low_u32(t23.val[0])),
      vcombine_u32(vget_low_u32(t01.val[1]), vget_low_u32(t23.val[1])),
      vcombine_u32(vget_high_u32(t01.val[0]), vget_high_u32(t23.val[0])),
      vcombine_u32(vget_high_u32(t01.val[1]), vget_high_u32(t23.val[1]))
    };
    for (int b = 0; b < 4; ++b) {
      const size_t off = static_cast<size_t>(b) * 64u + static_cast<size_t>(i) * 4u;
      uint8x16_t pin = vld1q_u8(in + off);
      vst1q_u8(out + off, veorq_u8(pin, vreinterpretq_u8_u32(rows[b])));
    }
  }
  bvm_secure_zero(x, sizeof(x));
  bvm_secure_zero(init, sizeof(init));
}
#endif

void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t* in, size_t len, uint8_t* out) {
  uint32_t ctr = 1;
  size_t off = 0;
#ifdef BVM_USE_NEON_CHACHA
  while (off + 256 <= len) {
    chacha20_xor_4blocks_neon(key, ctr, nonce, in + off, out + off);
    ctr += 4;
    off += 256;
  }
#endif
  uint8_t ks[64]{};
  while (off < len) {
    chacha20_block(key, ctr++, nonce, ks);
    size_t n = len - off;
    if (n > 64) n = 64;
    for (size_t i = 0; i < n; ++i) out[off + i] = static_cast<uint8_t>(in[off + i] ^ ks[i]);
    off += n;
  }
  bvm_secure_zero(ks, sizeof(ks));
}

struct Poly1305 {
  uint32_t r[5]{}, h[5]{}, pad[4]{};

  explicit Poly1305(const uint8_t key[32]) {
    uint32_t t0 = load_le32(key + 0) & 0x0fffffffu;
    uint32_t t1 = load_le32(key + 4) & 0x0ffffffcu;
    uint32_t t2 = load_le32(key + 8) & 0x0ffffffcu;
    uint32_t t3 = load_le32(key + 12) & 0x0ffffffcu;
    r[0] = t0 & 0x03ffffffu;
    r[1] = ((t0 >> 26) | (t1 << 6)) & 0x03ffff03u;
    r[2] = ((t1 >> 20) | (t2 << 12)) & 0x03ffc0ffu;
    r[3] = ((t2 >> 14) | (t3 << 18)) & 0x03f03fffu;
    r[4] = (t3 >> 8) & 0x000fffffu;
    pad[0] = load_le32(key + 16); pad[1] = load_le32(key + 20);
    pad[2] = load_le32(key + 24); pad[3] = load_le32(key + 28);
  }

  void block(const uint8_t m[16], uint32_t hibit) {
    uint32_t s1 = r[1] * 5, s2 = r[2] * 5, s3 = r[3] * 5, s4 = r[4] * 5;
    uint32_t t0 = load_le32(m + 0), t1 = load_le32(m + 4);
    uint32_t t2 = load_le32(m + 8), t3 = load_le32(m + 12);
    h[0] += t0 & 0x03ffffffu;
    h[1] += ((t0 >> 26) | (t1 << 6)) & 0x03ffffffu;
    h[2] += ((t1 >> 20) | (t2 << 12)) & 0x03ffffffu;
    h[3] += ((t2 >> 14) | (t3 << 18)) & 0x03ffffffu;
    h[4] += (t3 >> 8) | (hibit << 24);
    uint64_t d0 = (uint64_t)h[0]*r[0] + (uint64_t)h[1]*s4 + (uint64_t)h[2]*s3 + (uint64_t)h[3]*s2 + (uint64_t)h[4]*s1;
    uint64_t d1 = (uint64_t)h[0]*r[1] + (uint64_t)h[1]*r[0] + (uint64_t)h[2]*s4 + (uint64_t)h[3]*s3 + (uint64_t)h[4]*s2;
    uint64_t d2 = (uint64_t)h[0]*r[2] + (uint64_t)h[1]*r[1] + (uint64_t)h[2]*r[0] + (uint64_t)h[3]*s4 + (uint64_t)h[4]*s3;
    uint64_t d3 = (uint64_t)h[0]*r[3] + (uint64_t)h[1]*r[2] + (uint64_t)h[2]*r[1] + (uint64_t)h[3]*r[0] + (uint64_t)h[4]*s4;
    uint64_t d4 = (uint64_t)h[0]*r[4] + (uint64_t)h[1]*r[3] + (uint64_t)h[2]*r[2] + (uint64_t)h[3]*r[1] + (uint64_t)h[4]*r[0];
    uint64_t c;
    c = d0 >> 26; h[0] = (uint32_t)(d0 & 0x3ffffffu); d1 += c;
    c = d1 >> 26; h[1] = (uint32_t)(d1 & 0x3ffffffu); d2 += c;
    c = d2 >> 26; h[2] = (uint32_t)(d2 & 0x3ffffffu); d3 += c;
    c = d3 >> 26; h[3] = (uint32_t)(d3 & 0x3ffffffu); d4 += c;
    c = d4 >> 26; h[4] = (uint32_t)(d4 & 0x3ffffffu); h[0] += (uint32_t)(c * 5);
    c = h[0] >> 26; h[0] &= 0x3ffffffu; h[1] += (uint32_t)c;
  }

  void update_padded(const uint8_t* p, size_t n) {
    if (n == 0 || p == nullptr) return;
    size_t off = 0;
    while (off + 16 <= n) { block(p + off, 1); off += 16; }
    if (off < n) {
      uint8_t tail[16]{};
      std::memcpy(tail, p + off, n - off);
      block(tail, 1);
    }
  }

  void finish(uint8_t tag[16]) {
    uint32_t c;
    c = h[1] >> 26; h[1] &= 0x3ffffffu; h[2] += c;
    c = h[2] >> 26; h[2] &= 0x3ffffffu; h[3] += c;
    c = h[3] >> 26; h[3] &= 0x3ffffffu; h[4] += c;
    c = h[4] >> 26; h[4] &= 0x3ffffffu; h[0] += c * 5;
    c = h[0] >> 26; h[0] &= 0x3ffffffu; h[1] += c;
    uint32_t g[5]{};
    g[0] = h[0] + 5; c = g[0] >> 26; g[0] &= 0x3ffffffu;
    g[1] = h[1] + c; c = g[1] >> 26; g[1] &= 0x3ffffffu;
    g[2] = h[2] + c; c = g[2] >> 26; g[2] &= 0x3ffffffu;
    g[3] = h[3] + c; c = g[3] >> 26; g[3] &= 0x3ffffffu;
    g[4] = h[4] + c - (1u << 26);
    uint32_t mask = (g[4] >> 31) - 1u;
    for (int i = 0; i < 5; ++i) h[i] = (h[i] & ~mask) | (g[i] & mask);
    uint64_t f0 = (uint64_t)h[0] | ((uint64_t)h[1] << 26);
    uint64_t f1 = ((uint64_t)h[1] >> 6) | ((uint64_t)h[2] << 20);
    uint64_t f2 = ((uint64_t)h[2] >> 12) | ((uint64_t)h[3] << 14);
    uint64_t f3 = ((uint64_t)h[3] >> 18) | ((uint64_t)h[4] << 8);
    u128 acc = ((uint32_t)f0) + (u128)pad[0];
    store_le32(tag + 0, static_cast<uint32_t>(acc)); acc >>= 32;
    acc += ((uint32_t)f1) + (u128)pad[1];
    store_le32(tag + 4, static_cast<uint32_t>(acc)); acc >>= 32;
    acc += ((uint32_t)f2) + (u128)pad[2];
    store_le32(tag + 8, static_cast<uint32_t>(acc)); acc >>= 32;
    acc += ((uint32_t)f3) + (u128)pad[3];
    store_le32(tag + 12, static_cast<uint32_t>(acc));
  }
};

void compute_aead_tag(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t* aad, size_t aad_len,
                      const uint8_t* ct, size_t ct_len, uint8_t tag[16]) {
  uint8_t otk[64]{};
  chacha20_block(key, 0, nonce, otk);
  Poly1305 poly(otk);
  poly.update_padded(aad, aad_len);
  poly.update_padded(ct, ct_len);
  uint8_t lens[16]{};
  store_le64(lens, static_cast<uint64_t>(aad_len));
  store_le64(lens + 8, static_cast<uint64_t>(ct_len));
  poly.block(lens, 1);
  poly.finish(tag);
  bvm_secure_zero(otk, sizeof(otk));
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                                 const uint8_t* aad, size_t aad_len,
                                 const uint8_t* pt, size_t pt_len,
                                 uint8_t* ct, uint8_t tag[16]) {
  if (key == nullptr || nonce == nullptr || tag == nullptr) return BVM_ERR_INVALID_ARG;
  if ((aad_len > 0 && aad == nullptr) || (pt_len > 0 && (pt == nullptr || ct == nullptr))) return BVM_ERR_INVALID_ARG;
  if (pt_len > 0) chacha20_xor(key, nonce, pt, pt_len, ct);
  compute_aead_tag(key, nonce, aad, aad_len, ct, pt_len, tag);
  return BVM_OK;
}

BVM_API int32_t bvm_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                                 const uint8_t* aad, size_t aad_len,
                                 const uint8_t* ct, size_t ct_len,
                                 const uint8_t tag[16], uint8_t* pt) {
  if (key == nullptr || nonce == nullptr || tag == nullptr) return BVM_ERR_INVALID_ARG;
  if ((aad_len > 0 && aad == nullptr) || (ct_len > 0 && (ct == nullptr || pt == nullptr))) return BVM_ERR_INVALID_ARG;
  uint8_t expected[16]{};
  compute_aead_tag(key, nonce, aad, aad_len, ct, ct_len, expected);
  const int ok = bvm_ct_equal(expected, tag, 16);
  bvm_secure_zero(expected, sizeof(expected));
  if (!ok) {
    if (ct_len > 0) bvm_secure_zero(pt, ct_len);
    return BVM_ERR_AUTH_FAIL;
  }
  if (ct_len > 0) chacha20_xor(key, nonce, ct, ct_len, pt);
  return BVM_OK;
}

}  // extern "C"
