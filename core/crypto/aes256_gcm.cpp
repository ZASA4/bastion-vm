#include "bvm_aes_gcm.h"
#include "bvm_crypto.h"
#include "crypto/aes256_gcm_pmull.hpp"
#include "crypto/aes256_gcm_tables.hpp"

#include <cstring>

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)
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

int32_t gcm_crypt_impl(bool use_hw, bool encrypt, const uint8_t key[32], const uint8_t iv[12],
                       const uint8_t* aad, size_t aad_len, const uint8_t* in, size_t len,
                       uint8_t* out, uint8_t tag[16]) {
  uint8_t rk[15][16]{}, h[16]{}, j0[16]{}, y[16]{}, cb[16]{}, ks[16]{};
  aes256_expand_key(key, rk);
  std::memcpy(j0, iv, 12); j0[15] = 1u;
  std::memcpy(cb, j0, 16);
#if BVM_HAVE_ARM_AES_PMULL
  if (use_hw) {
    using namespace bvm_gcm_pmull;
    uint8x16_t rkv[15]{};
    for (int r = 0; r < 15; ++r) rkv[r] = vld1q_u8(rk[r]);
    const HPowers hp(aes_hw_block(rkv, vdupq_n_u8(0)));
    uint8x16_t y_ref = ghash_bytes_ref(vdupq_n_u8(0), aad, aad_len, hp);
    const uint32x4_t ctr_base = vreinterpretq_u32_u8(vld1q_u8(j0));
    uint32_t ctr = 1u;
    size_t off = 0u;
    while (off + 128u <= len) {
      uint8x16_t ci[8], co[8];
      ctr8_crypt(rkv, ctr_base, ctr, in + off, out + off, ci, co);
      y_ref = ghash_8blk_ref(y_ref, encrypt ? co : ci, hp);
      off += 128u;
    }
    while (off + 64u <= len) {
      uint8x16_t c0 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(++ctr), ctr_base, 3));
      uint8x16_t c1 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(++ctr), ctr_base, 3));
      uint8x16_t c2 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(++ctr), ctr_base, 3));
      uint8x16_t c3 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(++ctr), ctr_base, 3));
      for (int r = 0; r < 13; ++r) {
        const uint8x16_t kr = rkv[r];
        c0 = vaesmcq_u8(vaeseq_u8(c0, kr)); c1 = vaesmcq_u8(vaeseq_u8(c1, kr));
        c2 = vaesmcq_u8(vaeseq_u8(c2, kr)); c3 = vaesmcq_u8(vaeseq_u8(c3, kr));
      }
      const uint8x16_t k13 = rkv[13], k14 = rkv[14];
      const uint8x16_t i0 = vld1q_u8(in + off), i1 = vld1q_u8(in + off + 16);
      const uint8x16_t i2 = vld1q_u8(in + off + 32), i3 = vld1q_u8(in + off + 48);
      const uint8x16_t o0 = veorq_u8(i0, veorq_u8(vaeseq_u8(c0, k13), k14));
      const uint8x16_t o1 = veorq_u8(i1, veorq_u8(vaeseq_u8(c1, k13), k14));
      const uint8x16_t o2 = veorq_u8(i2, veorq_u8(vaeseq_u8(c2, k13), k14));
      const uint8x16_t o3 = veorq_u8(i3, veorq_u8(vaeseq_u8(c3, k13), k14));
      vst1q_u8(out + off, o0); vst1q_u8(out + off + 16, o1);
      vst1q_u8(out + off + 32, o2); vst1q_u8(out + off + 48, o3);
      y_ref = encrypt ? ghash_4blk_ref(y_ref, o0, o1, o2, o3, hp)
                      : ghash_4blk_ref(y_ref, i0, i1, i2, i3, hp);
      off += 64u;
    }
    while (off + 16u <= len) {
      const uint8x16_t cbv = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(++ctr), ctr_base, 3));
      const uint8x16_t i0 = vld1q_u8(in + off);
      const uint8x16_t o0 = veorq_u8(i0, aes_hw_block(rkv, cbv));
      vst1q_u8(out + off, o0);
      y_ref = ghash_mul1_ref(veorq_u8(y_ref, vrbitq_u8(encrypt ? o0 : i0)), hp.h[0]);
      off += 16u;
    }
    if (off < len) {
      const uint8x16_t cbv = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(++ctr), ctr_base, 3));
      vst1q_u8(ks, aes_hw_block(rkv, cbv));
      const size_t take = len - off;
      uint8_t cblk[16]{};
      for (size_t i = 0; i < take; ++i) {
        const uint8_t ib = in[off + i];
        const uint8_t ob = static_cast<uint8_t>(ib ^ ks[i]);
        out[off + i] = ob;
        cblk[i] = encrypt ? ob : ib;
      }
      y_ref = ghash_mul1_ref(veorq_u8(y_ref, vrbitq_u8(vld1q_u8(cblk))), hp.h[0]);
    }
    uint8_t lb[16]{};
    store_be64(lb, static_cast<uint64_t>(aad_len) * 8ULL);
    store_be64(lb + 8, static_cast<uint64_t>(len) * 8ULL);
    y_ref = ghash_mul1_ref(veorq_u8(y_ref, vrbitq_u8(vld1q_u8(lb))), hp.h[0]);
    vst1q_u8(y, vrbitq_u8(y_ref));
    vst1q_u8(ks, aes_hw_block(rkv, vld1q_u8(j0)));
    for (int i = 0; i < 16; ++i) tag[i] = static_cast<uint8_t>(y[i] ^ ks[i]);
    bvm_secure_zero(rk, sizeof(rk)); bvm_secure_zero(ks, sizeof(ks));
    return BVM_OK;
  }
#else
  (void)use_hw;
#endif
  aes256_encrypt_block_scalar(rk, h, h);
  GHashScalar gs; gs.init(h);
  gs.update(y, aad, aad_len);
  size_t off = 0u;
  while (off < len) {
    inc32(cb);
    aes256_encrypt_block_scalar(rk, cb, ks);
    const size_t take = (len - off) < 16u ? (len - off) : 16u;
    uint8_t cblk[16]{};
    for (size_t i = 0; i < take; ++i) {
      const uint8_t ib = in[off + i];
      const uint8_t ob = static_cast<uint8_t>(ib ^ ks[i]);
      out[off + i] = ob;
      cblk[i] = encrypt ? ob : ib;
    }
    gs.update(y, cblk, 16);
    off += take;
  }
  uint8_t lb[16]{};
  store_be64(lb, static_cast<uint64_t>(aad_len) * 8ULL);
  store_be64(lb + 8, static_cast<uint64_t>(len) * 8ULL);
  gs.update(y, lb, 16);
  aes256_encrypt_block_scalar(rk, j0, ks);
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
