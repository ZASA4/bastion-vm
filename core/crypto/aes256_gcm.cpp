#include "bvm_aes_gcm.h"
#include "bvm_crypto.h"
#include "crypto/aes256_gcm_tables.hpp"

#include <cstring>

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)
#include <arm_neon.h>
#define BVM_HAVE_ARM_AES_PMULL 1
#else
#define BVM_HAVE_ARM_AES_PMULL 0
#endif

namespace {

using bvm_gcm_tbl::GHashScalar;
using bvm_gcm_tbl::inc32;
using bvm_gcm_tbl::sbox_ct;
using bvm_gcm_tbl::store_be64;
using bvm_gcm_tbl::xtime;

inline void aes256_expand_key(const uint8_t key[32], uint8_t rk[15][16]) {
  static const uint8_t rcon[7] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};
  uint8_t w[240]{};
  std::memcpy(w, key, 32);
  for (size_t i = 8; i < 60; ++i) {
    uint8_t t[4]{w[i * 4 - 4], w[i * 4 - 3], w[i * 4 - 2], w[i * 4 - 1]};
    if (i % 8 == 0) {
      const uint8_t u = t[0];
      t[0] = static_cast<uint8_t>(sbox_ct(t[1]) ^ rcon[(i / 8) - 1]);
      t[1] = sbox_ct(t[2]); t[2] = sbox_ct(t[3]); t[3] = sbox_ct(u);
    } else if (i % 8 == 4) {
      for (int j = 0; j < 4; ++j) t[j] = sbox_ct(t[j]);
    }
    for (size_t j = 0; j < 4; ++j) w[i * 4 + j] = static_cast<uint8_t>(w[(i - 8) * 4 + j] ^ t[j]);
  }
  for (size_t r = 0; r < 15; ++r) std::memcpy(rk[r], w + r * 16, 16);
  bvm_secure_zero(w, sizeof(w));
}

void aes256_encrypt_block_scalar(const uint8_t rk[15][16], const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16]{};
  for (int i = 0; i < 16; ++i) s[i] = static_cast<uint8_t>(in[i] ^ rk[0][i]);
  for (int r = 1; r < 14; ++r) {
    uint8_t t[16]{};
    for (int i = 0; i < 16; ++i) t[i] = sbox_ct(s[i]);
    uint8_t u[16] = {t[0],t[5],t[10],t[15],t[4],t[9],t[14],t[3],t[8],t[13],t[2],t[7],t[12],t[1],t[6],t[11]};
    for (int c = 0; c < 4; ++c) {
      const uint8_t a0 = u[c * 4], a1 = u[c * 4 + 1], a2 = u[c * 4 + 2], a3 = u[c * 4 + 3];
      const uint8_t xr = static_cast<uint8_t>(a0 ^ a1 ^ a2 ^ a3);
      s[c * 4 + 0] = static_cast<uint8_t>(a0 ^ xr ^ xtime(static_cast<uint8_t>(a0 ^ a1)) ^ rk[r][c * 4 + 0]);
      s[c * 4 + 1] = static_cast<uint8_t>(a1 ^ xr ^ xtime(static_cast<uint8_t>(a1 ^ a2)) ^ rk[r][c * 4 + 1]);
      s[c * 4 + 2] = static_cast<uint8_t>(a2 ^ xr ^ xtime(static_cast<uint8_t>(a2 ^ a3)) ^ rk[r][c * 4 + 2]);
      s[c * 4 + 3] = static_cast<uint8_t>(a3 ^ xr ^ xtime(static_cast<uint8_t>(a3 ^ a0)) ^ rk[r][c * 4 + 3]);
    }
  }
  uint8_t t[16]{};
  for (int i = 0; i < 16; ++i) t[i] = sbox_ct(s[i]);
  uint8_t u[16] = {t[0],t[5],t[10],t[15],t[4],t[9],t[14],t[3],t[8],t[13],t[2],t[7],t[12],t[1],t[6],t[11]};
  for (int i = 0; i < 16; ++i) out[i] = static_cast<uint8_t>(u[i] ^ rk[14][i]);
}

#if BVM_HAVE_ARM_AES_PMULL
inline uint8x16_t aes_hw_block(const uint8x16_t rkv[15], uint8x16_t x) {
  for (int r = 0; r < 13; ++r) { x = vaeseq_u8(x, rkv[r]); x = vaesmcq_u8(x); }
  return veorq_u8(vaeseq_u8(x, rkv[13]), rkv[14]);
}

inline void ghash_hw_mul(uint8x16_t& y, const uint8x16_t h) {
  const uint8x16_t a = vrbitq_u8(y);
  const uint8x16_t b = vrbitq_u8(h);
  const poly64_t a0 = vgetq_lane_p64(vreinterpretq_p64_u8(a), 0);
  const poly64_t a1 = vgetq_lane_p64(vreinterpretq_p64_u8(a), 1);
  const poly64_t b0 = vgetq_lane_p64(vreinterpretq_p64_u8(b), 0);
  const poly64_t b1 = vgetq_lane_p64(vreinterpretq_p64_u8(b), 1);
  const uint64x2_t z0 = vreinterpretq_u64_p128(vmull_p64(a0, b0));
  const uint64x2_t z2 = vreinterpretq_u64_p128(vmull_p64(a1, b1));
  const uint64x2_t z1 = veorq_u64(vreinterpretq_u64_p128(vmull_p64(a0 ^ a1, b0 ^ b1)), veorq_u64(z0, z2));
  uint64_t l0 = vgetq_lane_u64(z0, 0);
  uint64_t l1 = vgetq_lane_u64(z0, 1) ^ vgetq_lane_u64(z1, 0);
  uint64_t h0 = vgetq_lane_u64(z2, 0) ^ vgetq_lane_u64(z1, 1);
  const uint64_t h1 = vgetq_lane_u64(z2, 1);
  const uint64x2_t r1 = vreinterpretq_u64_p128(vmull_p64(static_cast<poly64_t>(h1), static_cast<poly64_t>(0x87ULL)));
  l1 ^= vgetq_lane_u64(r1, 0);
  h0 ^= vgetq_lane_u64(r1, 1);
  const uint64x2_t r0 = vreinterpretq_u64_p128(vmull_p64(static_cast<poly64_t>(h0), static_cast<poly64_t>(0x87ULL)));
  l0 ^= vgetq_lane_u64(r0, 0);
  l1 ^= vgetq_lane_u64(r0, 1);
  y = vrbitq_u8(vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(l0), vcreate_u64(l1))));
}
#endif

int32_t gcm_crypt_impl(bool use_hw, bool encrypt, const uint8_t key[32], const uint8_t iv[12],
                       const uint8_t* aad, size_t aad_len, const uint8_t* in, size_t len,
                       uint8_t* out, uint8_t tag[16]) {
  uint8_t rk[15][16]{}, h[16]{}, j0[16]{}, y[16]{}, cb[16]{}, ks[16]{};
  aes256_expand_key(key, rk);
  std::memcpy(j0, iv, 12); j0[15] = 1u;
  std::memcpy(cb, j0, 16);
#if BVM_HAVE_ARM_AES_PMULL
  uint8x16_t rkv[15]{};
  uint8x16_t hv = vdupq_n_u8(0);
  if (use_hw) {
    for (int r = 0; r < 15; ++r) rkv[r] = vld1q_u8(rk[r]);
    hv = aes_hw_block(rkv, vdupq_n_u8(0));
    vst1q_u8(h, hv);
  } else {
    aes256_encrypt_block_scalar(rk, h, h);
  }
#else
  (void)use_hw;
  aes256_encrypt_block_scalar(rk, h, h);
#endif
  GHashScalar gs; gs.init(h);
  auto ghash_bytes = [&](const uint8_t* d, size_t n) {
#if BVM_HAVE_ARM_AES_PMULL
    if (use_hw) {
      uint8x16_t yv = vld1q_u8(y);
      while (n >= 16) { yv = veorq_u8(yv, vld1q_u8(d)); ghash_hw_mul(yv, hv); d += 16; n -= 16; }
      if (n > 0) { uint8_t pad[16]{}; std::memcpy(pad, d, n); yv = veorq_u8(yv, vld1q_u8(pad)); ghash_hw_mul(yv, hv); }
      vst1q_u8(y, yv);
      return;
    }
#endif
    gs.update(y, d, n);
  };
  auto aes_blk = [&](const uint8_t blk[16], uint8_t dst[16]) {
#if BVM_HAVE_ARM_AES_PMULL
    if (use_hw) { vst1q_u8(dst, aes_hw_block(rkv, vld1q_u8(blk))); return; }
#endif
    aes256_encrypt_block_scalar(rk, blk, dst);
  };
  ghash_bytes(aad, aad_len);
  size_t off = 0;
#if BVM_HAVE_ARM_AES_PMULL
  if (use_hw && len >= 16u) {
    uint8x16_t yv = vld1q_u8(y);
    while (off + 64u <= len) {
      uint8x16_t c0, c1, c2, c3;
      inc32(cb); c0 = vld1q_u8(cb);
      inc32(cb); c1 = vld1q_u8(cb);
      inc32(cb); c2 = vld1q_u8(cb);
      inc32(cb); c3 = vld1q_u8(cb);
      for (int r = 0; r < 13; ++r) {
        const uint8x16_t rk_r = rkv[r];
        c0 = vaesmcq_u8(vaeseq_u8(c0, rk_r));
        c1 = vaesmcq_u8(vaeseq_u8(c1, rk_r));
        c2 = vaesmcq_u8(vaeseq_u8(c2, rk_r));
        c3 = vaesmcq_u8(vaeseq_u8(c3, rk_r));
      }
      const uint8x16_t rk13 = rkv[13], rk14 = rkv[14];
      const uint8x16_t k0 = veorq_u8(vaeseq_u8(c0, rk13), rk14);
      const uint8x16_t k1 = veorq_u8(vaeseq_u8(c1, rk13), rk14);
      const uint8x16_t k2 = veorq_u8(vaeseq_u8(c2, rk13), rk14);
      const uint8x16_t k3 = veorq_u8(vaeseq_u8(c3, rk13), rk14);
      const uint8x16_t i0 = vld1q_u8(in + off), i1 = vld1q_u8(in + off + 16);
      const uint8x16_t i2 = vld1q_u8(in + off + 32), i3 = vld1q_u8(in + off + 48);
      const uint8x16_t o0 = veorq_u8(i0, k0), o1 = veorq_u8(i1, k1);
      const uint8x16_t o2 = veorq_u8(i2, k2), o3 = veorq_u8(i3, k3);
      vst1q_u8(out + off, o0); vst1q_u8(out + off + 16, o1);
      vst1q_u8(out + off + 32, o2); vst1q_u8(out + off + 48, o3);
      yv = veorq_u8(yv, encrypt ? o0 : i0); ghash_hw_mul(yv, hv);
      yv = veorq_u8(yv, encrypt ? o1 : i1); ghash_hw_mul(yv, hv);
      yv = veorq_u8(yv, encrypt ? o2 : i2); ghash_hw_mul(yv, hv);
      yv = veorq_u8(yv, encrypt ? o3 : i3); ghash_hw_mul(yv, hv);
      off += 64u;
    }
    while (off + 16u <= len) {
      inc32(cb);
      const uint8x16_t k0 = aes_hw_block(rkv, vld1q_u8(cb));
      const uint8x16_t i0 = vld1q_u8(in + off);
      const uint8x16_t o0 = veorq_u8(i0, k0);
      vst1q_u8(out + off, o0);
      yv = veorq_u8(yv, encrypt ? o0 : i0); ghash_hw_mul(yv, hv);
      off += 16u;
    }
    vst1q_u8(y, yv);
  }
#endif
  while (off < len) {
    inc32(cb);
    aes_blk(cb, ks);
    const size_t take = (len - off) < 16u ? (len - off) : 16u;
    uint8_t cblk[16]{};
    if (encrypt) {
      for (size_t i = 0; i < take; ++i) { out[off + i] = static_cast<uint8_t>(in[off + i] ^ ks[i]); cblk[i] = out[off + i]; }
    } else {
      for (size_t i = 0; i < take; ++i) { cblk[i] = in[off + i]; out[off + i] = static_cast<uint8_t>(in[off + i] ^ ks[i]); }
    }
    ghash_bytes(cblk, 16);
    off += take;
  }
  uint8_t lb[16]{};
  store_be64(lb, static_cast<uint64_t>(aad_len) * 8ULL);
  store_be64(lb + 8, static_cast<uint64_t>(len) * 8ULL);
  ghash_bytes(lb, 16);
  aes_blk(j0, ks);
  for (int i = 0; i < 16; ++i) tag[i] = static_cast<uint8_t>(y[i] ^ ks[i]);
  bvm_secure_zero(rk, sizeof(rk)); bvm_secure_zero(h, sizeof(h)); bvm_secure_zero(ks, sizeof(ks));
  return BVM_OK;
}

}  // namespace

extern "C" {

BVM_API int bvm_aes256_gcm_has_hw(void) { return BVM_HAVE_ARM_AES_PMULL; }

BVM_API int32_t bvm_aes256_gcm_encrypt_scalar(const uint8_t key[32], const uint8_t iv[12],
    const uint8_t* aad, size_t aad_len, const uint8_t* pt, size_t len, uint8_t* ct, uint8_t tag[16]) {
  if (!key || !iv || !tag || (aad_len > 0 && !aad) || (len > 0 && (!pt || !ct))) return BVM_ERR_INVALID_ARG;
  return gcm_crypt_impl(false, true, key, iv, aad, aad_len, pt, len, ct, tag);
}

BVM_API int32_t bvm_aes256_gcm_decrypt_scalar(const uint8_t key[32], const uint8_t iv[12],
    const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t len, const uint8_t tag[16], uint8_t* pt) {
  if (!key || !iv || !tag || (aad_len > 0 && !aad) || (len > 0 && (!ct || !pt))) return BVM_ERR_INVALID_ARG;
  uint8_t calc[16]{};
  gcm_crypt_impl(false, false, key, iv, aad, aad_len, ct, len, pt, calc);
  if (!bvm_ct_equal(calc, tag, 16)) { if (len > 0) bvm_secure_zero(pt, len); return BVM_ERR_AUTH_FAIL; }
  return BVM_OK;
}

BVM_API int32_t bvm_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12],
    const uint8_t* aad, size_t aad_len, const uint8_t* pt, size_t len, uint8_t* ct, uint8_t tag[16]) {
  if (!key || !iv || !tag || (aad_len > 0 && !aad) || (len > 0 && (!pt || !ct))) return BVM_ERR_INVALID_ARG;
  return gcm_crypt_impl(BVM_HAVE_ARM_AES_PMULL != 0, true, key, iv, aad, aad_len, pt, len, ct, tag);
}

BVM_API int32_t bvm_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12],
    const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t len, const uint8_t tag[16], uint8_t* pt) {
  if (!key || !iv || !tag || (aad_len > 0 && !aad) || (len > 0 && (!ct || !pt))) return BVM_ERR_INVALID_ARG;
  uint8_t calc[16]{};
  gcm_crypt_impl(BVM_HAVE_ARM_AES_PMULL != 0, false, key, iv, aad, aad_len, ct, len, pt, calc);
  if (!bvm_ct_equal(calc, tag, 16)) { if (len > 0) bvm_secure_zero(pt, len); return BVM_ERR_AUTH_FAIL; }
  return BVM_OK;
}

}  // extern "C"
