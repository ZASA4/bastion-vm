#ifndef BVM_AES256_GCM_PMULL_HPP
#define BVM_AES256_GCM_PMULL_HPP

#include <cstdint>
#include <cstring>

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)
#include <arm_neon.h>

namespace bvm_gcm_pmull {

inline uint8x16_t aes_hw_block(const uint8x16_t rkv[15], uint8x16_t x) {
  for (int r = 0; r < 13; ++r) { x = vaeseq_u8(x, rkv[r]); x = vaesmcq_u8(x); }
  return veorq_u8(vaeseq_u8(x, rkv[13]), rkv[14]);
}

inline void pmull_karatsuba(uint8x16_t a, uint8x16_t b,
                            uint64x2_t& z0, uint64x2_t& z1, uint64x2_t& z2) {
  const poly64_t a0 = vgetq_lane_p64(vreinterpretq_p64_u8(a), 0);
  const poly64_t a1 = vgetq_lane_p64(vreinterpretq_p64_u8(a), 1);
  const poly64_t b0 = vgetq_lane_p64(vreinterpretq_p64_u8(b), 0);
  const poly64_t b1 = vgetq_lane_p64(vreinterpretq_p64_u8(b), 1);
  z0 = vreinterpretq_u64_p128(vmull_p64(a0, b0));
  z2 = vreinterpretq_u64_p128(vmull_p64(a1, b1));
  const uint64x2_t zm = vreinterpretq_u64_p128(vmull_p64(a0 ^ a1, b0 ^ b1));
  z1 = veorq_u64(zm, veorq_u64(z0, z2));
}

inline void pmull_karatsuba_acc(uint8x16_t a, uint8x16_t b,
                                uint64x2_t& z0, uint64x2_t& z1, uint64x2_t& z2) {
  uint64x2_t t0, t1, t2;
  pmull_karatsuba(a, b, t0, t1, t2);
  z0 = veorq_u64(z0, t0);
  z1 = veorq_u64(z1, t1);
  z2 = veorq_u64(z2, t2);
}

inline uint8x16_t pmull_reduce_ref(uint64x2_t z0, uint64x2_t z1, uint64x2_t z2) {
  uint64_t l0 = vgetq_lane_u64(z0, 0);
  uint64_t l1 = vgetq_lane_u64(z0, 1) ^ vgetq_lane_u64(z1, 0);
  uint64_t h0 = vgetq_lane_u64(z2, 0) ^ vgetq_lane_u64(z1, 1);
  const uint64_t h1 = vgetq_lane_u64(z2, 1);
  const uint64x2_t r1 = vreinterpretq_u64_p128(
      vmull_p64(static_cast<poly64_t>(h1), static_cast<poly64_t>(0x87ULL)));
  l1 ^= vgetq_lane_u64(r1, 0);
  h0 ^= vgetq_lane_u64(r1, 1);
  const uint64x2_t r0 = vreinterpretq_u64_p128(
      vmull_p64(static_cast<poly64_t>(h0), static_cast<poly64_t>(0x87ULL)));
  l0 ^= vgetq_lane_u64(r0, 0);
  l1 ^= vgetq_lane_u64(r0, 1);
  return vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(l0), vcreate_u64(l1)));
}

inline uint8x16_t ghash_mul1_ref(uint8x16_t y_ref, uint8x16_t h_ref) {
  uint64x2_t z0, z1, z2;
  pmull_karatsuba(y_ref, h_ref, z0, z1, z2);
  return pmull_reduce_ref(z0, z1, z2);
}

/* Precompute H^1..H^8 in bit-reflected GF(2^128) domain. */
struct HPowers {
  uint8x16_t h[8];  // h[0]=H^1, ..., h[7]=H^8
  explicit HPowers(uint8x16_t hv_be) {
    h[0] = vrbitq_u8(hv_be);
    for (int i = 1; i < 8; ++i) h[i] = ghash_mul1_ref(h[i - 1], h[0]);
  }
};

/* 8-block aggregated Karatsuba PMULL GHASH (single reduction per 128 bytes). */
inline uint8x16_t ghash_8blk_ref(uint8x16_t y_ref, const uint8x16_t b[8], const HPowers& hp) {
  uint64x2_t z0, z1, z2;
  pmull_karatsuba(veorq_u8(y_ref, vrbitq_u8(b[0])), hp.h[7], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b[1]), hp.h[6], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b[2]), hp.h[5], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b[3]), hp.h[4], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b[4]), hp.h[3], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b[5]), hp.h[2], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b[6]), hp.h[1], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b[7]), hp.h[0], z0, z1, z2);
  return pmull_reduce_ref(z0, z1, z2);
}

inline uint8x16_t ghash_4blk_ref(uint8x16_t y_ref, uint8x16_t b0, uint8x16_t b1,
                                 uint8x16_t b2, uint8x16_t b3, const HPowers& hp) {
  uint64x2_t z0, z1, z2;
  pmull_karatsuba(veorq_u8(y_ref, vrbitq_u8(b0)), hp.h[3], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b1), hp.h[2], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b2), hp.h[1], z0, z1, z2);
  pmull_karatsuba_acc(vrbitq_u8(b3), hp.h[0], z0, z1, z2);
  return pmull_reduce_ref(z0, z1, z2);
}

inline uint8x16_t ghash_bytes_ref(uint8x16_t y_ref, const uint8_t* d, size_t n, const HPowers& hp) {
  while (n >= 64u) {
    y_ref = ghash_4blk_ref(y_ref, vld1q_u8(d), vld1q_u8(d + 16), vld1q_u8(d + 32), vld1q_u8(d + 48), hp);
    d += 64u; n -= 64u;
  }
  while (n >= 16u) {
    y_ref = ghash_mul1_ref(veorq_u8(y_ref, vrbitq_u8(vld1q_u8(d))), hp.h[0]);
    d += 16u; n -= 16u;
  }
  if (n > 0u) {
    uint8_t pad[16]{};
    std::memcpy(pad, d, n);
    y_ref = ghash_mul1_ref(veorq_u8(y_ref, vrbitq_u8(vld1q_u8(pad))), hp.h[0]);
  }
  return y_ref;
}

inline void ctr8_crypt(const uint8x16_t rkv[15], uint32x4_t ctr_base, uint32_t& ctr,
                       const uint8_t* in, uint8_t* out, uint8x16_t ci[8], uint8x16_t co[8]) {
  uint8x16_t c[8];
  for (int i = 0; i < 8; ++i) {
    c[i] = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(++ctr), ctr_base, 3));
  }
  for (int r = 0; r < 13; ++r) {
    const uint8x16_t kr = rkv[r];
    for (int i = 0; i < 8; ++i) c[i] = vaesmcq_u8(vaeseq_u8(c[i], kr));
  }
  const uint8x16_t k13 = rkv[13], k14 = rkv[14];
  for (int i = 0; i < 8; ++i) {
    const uint8x16_t ks = veorq_u8(vaeseq_u8(c[i], k13), k14);
    ci[i] = vld1q_u8(in + i * 16);
    co[i] = veorq_u8(ci[i], ks);
    vst1q_u8(out + i * 16, co[i]);
  }
}

}  // namespace bvm_gcm_pmull
#endif

#endif  // BVM_AES256_GCM_PMULL_HPP
