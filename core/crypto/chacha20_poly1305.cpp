#include "bvm_crypto.h"
#include "crypto/poly1305_fast.hpp"

#include <cstring>
#if defined(__aarch64__) || defined(__arm64__)
#include <arm_neon.h>
#define BVM_USE_NEON_CHACHA 1
#endif

namespace {

using bvm_poly_fast::Poly1305Fast;
using bvm_poly_fast::load_le32;
using bvm_poly_fast::store_le32;
using bvm_poly_fast::store_le64;

inline uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); }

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
inline uint32x4_t neon_rotl16(uint32x4_t v, uint8x16_t tbl) {
  return vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(v), tbl));
}
inline uint32x4_t neon_rotl8(uint32x4_t v, uint8x16_t tbl) {
  return vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(v), tbl));
}
inline uint32x4_t neon_rotl12(uint32x4_t v) {
  return vsliq_n_u32(vshrq_n_u32(v, 20), v, 12);
}
inline uint32x4_t neon_rotl7(uint32x4_t v) {
  return vsliq_n_u32(vshrq_n_u32(v, 25), v, 7);
}
inline void neon_qround(uint32x4_t s[16], int a, int b, int c, int d,
                        uint8x16_t t16, uint8x16_t t8) {
  s[a] = vaddq_u32(s[a], s[b]); s[d] = neon_rotl16(veorq_u32(s[d], s[a]), t16);
  s[c] = vaddq_u32(s[c], s[d]); s[b] = neon_rotl12(veorq_u32(s[b], s[c]));
  s[a] = vaddq_u32(s[a], s[b]); s[d] = neon_rotl8(veorq_u32(s[d], s[a]), t8);
  s[c] = vaddq_u32(s[c], s[d]); s[b] = neon_rotl7(veorq_u32(s[b], s[c]));
}

inline void neon_xor_transpose4(const uint32x4_t v0, const uint32x4_t v1,
                                const uint32x4_t v2, const uint32x4_t v3,
                                const uint8_t* in, uint8_t* out, size_t off) {
  const uint32x4x2_t t01 = vtrnq_u32(v0, v1);
  const uint32x4x2_t t23 = vtrnq_u32(v2, v3);
  const uint32x4_t r0 = vcombine_u32(vget_low_u32(t01.val[0]), vget_low_u32(t23.val[0]));
  const uint32x4_t r1 = vcombine_u32(vget_low_u32(t01.val[1]), vget_low_u32(t23.val[1]));
  const uint32x4_t r2 = vcombine_u32(vget_high_u32(t01.val[0]), vget_high_u32(t23.val[0]));
  const uint32x4_t r3 = vcombine_u32(vget_high_u32(t01.val[1]), vget_high_u32(t23.val[1]));
  vst1q_u8(out + off + 0,   veorq_u8(vld1q_u8(in + off + 0),   vreinterpretq_u8_u32(r0)));
  vst1q_u8(out + off + 64,  veorq_u8(vld1q_u8(in + off + 64),  vreinterpretq_u8_u32(r1)));
  vst1q_u8(out + off + 128, veorq_u8(vld1q_u8(in + off + 128), vreinterpretq_u8_u32(r2)));
  vst1q_u8(out + off + 192, veorq_u8(vld1q_u8(in + off + 192), vreinterpretq_u8_u32(r3)));
}

size_t chacha20_xor_neon(const uint8_t key[32], uint32_t* ctr,
                         const uint8_t nonce[12], const uint8_t* in,
                         size_t len, uint8_t* out) {
  static const uint8_t kRot16[16] = {2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13};
  static const uint8_t kRot8[16]  = {3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14};
  const uint8x16_t t16 = vld1q_u8(kRot16);
  const uint8x16_t t8 = vld1q_u8(kRot8);
  const uint32x4_t four = vdupq_n_u32(4u);

  uint32x4_t init[16];
  init[0] = vdupq_n_u32(0x61707865u); init[1] = vdupq_n_u32(0x3320646eu);
  init[2] = vdupq_n_u32(0x79622d32u); init[3] = vdupq_n_u32(0x6b206574u);
  for (int i = 0; i < 8; ++i) init[4 + i] = vdupq_n_u32(load_le32(key + i * 4));
  const uint32_t ctrs[4] = {*ctr, *ctr + 1u, *ctr + 2u, *ctr + 3u};
  init[12] = vld1q_u32(ctrs);
  init[13] = vdupq_n_u32(load_le32(nonce));
  init[14] = vdupq_n_u32(load_le32(nonce + 4));
  init[15] = vdupq_n_u32(load_le32(nonce + 8));

  uint32x4_t x[16], y[16];
  size_t off = 0;
  const uint32x4_t eight = vdupq_n_u32(8u);
  while (off + 512 <= len) {
    const uint32x4_t init12_b = vaddq_u32(init[12], four);
    for (int i = 0; i < 16; ++i) { x[i] = init[i]; y[i] = init[i]; }
    y[12] = init12_b;
    for (int i = 0; i < 10; ++i) {
      neon_qround(x, 0, 4, 8, 12, t16, t8); neon_qround(y, 0, 4, 8, 12, t16, t8);
      neon_qround(x, 1, 5, 9, 13, t16, t8); neon_qround(y, 1, 5, 9, 13, t16, t8);
      neon_qround(x, 2, 6, 10, 14, t16, t8); neon_qround(y, 2, 6, 10, 14, t16, t8);
      neon_qround(x, 3, 7, 11, 15, t16, t8); neon_qround(y, 3, 7, 11, 15, t16, t8);
      neon_qround(x, 0, 5, 10, 15, t16, t8); neon_qround(y, 0, 5, 10, 15, t16, t8);
      neon_qround(x, 1, 6, 11, 12, t16, t8); neon_qround(y, 1, 6, 11, 12, t16, t8);
      neon_qround(x, 2, 7, 8, 13, t16, t8); neon_qround(y, 2, 7, 8, 13, t16, t8);
      neon_qround(x, 3, 4, 9, 14, t16, t8); neon_qround(y, 3, 4, 9, 14, t16, t8);
    }
    neon_xor_transpose4(vaddq_u32(x[0], init[0]), vaddq_u32(x[1], init[1]),
                        vaddq_u32(x[2], init[2]), vaddq_u32(x[3], init[3]), in + off, out + off, 0);
    neon_xor_transpose4(vaddq_u32(x[4], init[4]), vaddq_u32(x[5], init[5]),
                        vaddq_u32(x[6], init[6]), vaddq_u32(x[7], init[7]), in + off, out + off, 16);
    neon_xor_transpose4(vaddq_u32(x[8], init[8]), vaddq_u32(x[9], init[9]),
                        vaddq_u32(x[10], init[10]), vaddq_u32(x[11], init[11]), in + off, out + off, 32);
    neon_xor_transpose4(vaddq_u32(x[12], init[12]), vaddq_u32(x[13], init[13]),
                        vaddq_u32(x[14], init[14]), vaddq_u32(x[15], init[15]), in + off, out + off, 48);
    neon_xor_transpose4(vaddq_u32(y[0], init[0]), vaddq_u32(y[1], init[1]),
                        vaddq_u32(y[2], init[2]), vaddq_u32(y[3], init[3]), in + off + 256, out + off + 256, 0);
    neon_xor_transpose4(vaddq_u32(y[4], init[4]), vaddq_u32(y[5], init[5]),
                        vaddq_u32(y[6], init[6]), vaddq_u32(y[7], init[7]), in + off + 256, out + off + 256, 16);
    neon_xor_transpose4(vaddq_u32(y[8], init[8]), vaddq_u32(y[9], init[9]),
                        vaddq_u32(y[10], init[10]), vaddq_u32(y[11], init[11]), in + off + 256, out + off + 256, 32);
    neon_xor_transpose4(vaddq_u32(y[12], init12_b), vaddq_u32(y[13], init[13]),
                        vaddq_u32(y[14], init[14]), vaddq_u32(y[15], init[15]), in + off + 256, out + off + 256, 48);
    init[12] = vaddq_u32(init[12], eight);
    *ctr += 8u;
    off += 512;
  }
  while (off + 256 <= len) {
    for (int i = 0; i < 16; ++i) x[i] = init[i];
    for (int i = 0; i < 10; ++i) {
      neon_qround(x, 0, 4, 8, 12, t16, t8); neon_qround(x, 1, 5, 9, 13, t16, t8);
      neon_qround(x, 2, 6, 10, 14, t16, t8); neon_qround(x, 3, 7, 11, 15, t16, t8);
      neon_qround(x, 0, 5, 10, 15, t16, t8); neon_qround(x, 1, 6, 11, 12, t16, t8);
      neon_qround(x, 2, 7, 8, 13, t16, t8); neon_qround(x, 3, 4, 9, 14, t16, t8);
    }
    neon_xor_transpose4(vaddq_u32(x[0], init[0]), vaddq_u32(x[1], init[1]),
                        vaddq_u32(x[2], init[2]), vaddq_u32(x[3], init[3]), in + off, out + off, 0);
    neon_xor_transpose4(vaddq_u32(x[4], init[4]), vaddq_u32(x[5], init[5]),
                        vaddq_u32(x[6], init[6]), vaddq_u32(x[7], init[7]), in + off, out + off, 16);
    neon_xor_transpose4(vaddq_u32(x[8], init[8]), vaddq_u32(x[9], init[9]),
                        vaddq_u32(x[10], init[10]), vaddq_u32(x[11], init[11]), in + off, out + off, 32);
    neon_xor_transpose4(vaddq_u32(x[12], init[12]), vaddq_u32(x[13], init[13]),
                        vaddq_u32(x[14], init[14]), vaddq_u32(x[15], init[15]), in + off, out + off, 48);
    init[12] = vaddq_u32(init[12], four);
    *ctr += 4u;
    off += 256;
  }
  bvm_secure_zero(x, sizeof(x));
  bvm_secure_zero(y, sizeof(y));
  bvm_secure_zero(init, sizeof(init));
  return off;
}
#endif

void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                  const uint8_t* in, size_t len, uint8_t* out) {
  uint32_t ctr = 1;
  size_t off = 0;
#ifdef BVM_USE_NEON_CHACHA
  if (len >= 256) {
    off = chacha20_xor_neon(key, &ctr, nonce, in, len, out);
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

void compute_aead_tag(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t* aad, size_t aad_len,
                      const uint8_t* ct, size_t ct_len, uint8_t tag[16]) {
  uint8_t otk[64]{};
  chacha20_block(key, 0, nonce, otk);
  Poly1305Fast poly(otk);
  poly.update_padded(aad, aad_len);
  poly.update_padded(ct, ct_len);
  uint8_t lens[16]{};
  store_le64(lens, static_cast<uint64_t>(aad_len));
  store_le64(lens + 8, static_cast<uint64_t>(ct_len));
  poly.block(lens, 1ULL);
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
