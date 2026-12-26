#include "bvm_crypto.h"
#include "crypto/sha_consts.hpp"
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#if defined(__aarch64__) && defined(__ARM_FEATURE_SHA2)
#include <arm_neon.h>
#endif
namespace {

using bvm_sha_k::K256;
using bvm_sha_k::K512;

#if !(defined(__aarch64__) && defined(__ARM_FEATURE_SHA2))
inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }
inline uint32_t load_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
#endif
inline uint64_t rotr64(uint64_t x, uint64_t n) { return (x >> n) | (x << (64u - n)); }
inline void store_be32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v >> 24); p[1] = static_cast<uint8_t>(v >> 16);
  p[2] = static_cast<uint8_t>(v >> 8);  p[3] = static_cast<uint8_t>(v);
}
inline uint64_t load_be64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
  return v;
}
inline void store_be64(uint8_t* p, uint64_t v) {
  store_be32(p, static_cast<uint32_t>(v >> 32));
  store_be32(p + 4, static_cast<uint32_t>(v));
}

struct Sha256Ctx {
  uint32_t h[8] = {
    0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
    0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
  };
  uint8_t buf[64]{};
  size_t buf_len = 0;
  uint64_t total = 0;

  void compress(const uint8_t* blk) {
#if defined(__aarch64__) && defined(__ARM_FEATURE_SHA2)
    uint32x4_t s0 = vld1q_u32(h), s1 = vld1q_u32(h + 4);
    uint32x4_t m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk)));
    uint32x4_t m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 16)));
    uint32x4_t m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 32)));
    uint32x4_t m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 48)));
    uint32x4_t abcd = s0, efgh = s1, t;
    auto rnd = [&](uint32x4_t m, int ki) {
      t = abcd; uint32x4_t tmp = vaddq_u32(m, vld1q_u32(K256 + ki));
      abcd = vsha256hq_u32(abcd, efgh, tmp); efgh = vsha256h2q_u32(efgh, t, tmp);
    };
    auto sch = [](uint32x4_t a, uint32x4_t b, uint32x4_t c, uint32x4_t d) {
      return vsha256su1q_u32(vsha256su0q_u32(a, b), c, d);
    };
    rnd(m0,0);  m0=sch(m0,m1,m2,m3); rnd(m1,4);  m1=sch(m1,m2,m3,m0);
    rnd(m2,8);  m2=sch(m2,m3,m0,m1); rnd(m3,12); m3=sch(m3,m0,m1,m2);
    rnd(m0,16); m0=sch(m0,m1,m2,m3); rnd(m1,20); m1=sch(m1,m2,m3,m0);
    rnd(m2,24); m2=sch(m2,m3,m0,m1); rnd(m3,28); m3=sch(m3,m0,m1,m2);
    rnd(m0,32); m0=sch(m0,m1,m2,m3); rnd(m1,36); m1=sch(m1,m2,m3,m0);
    rnd(m2,40); m2=sch(m2,m3,m0,m1); rnd(m3,44); m3=sch(m3,m0,m1,m2);
    rnd(m0,48); rnd(m1,52); rnd(m2,56); rnd(m3,60);
    vst1q_u32(h, vaddq_u32(s0, abcd)); vst1q_u32(h + 4, vaddq_u32(s1, efgh));
#else
    uint32_t w[64]{};
    for (int i = 0; i < 16; ++i) w[i] = load_be32(blk + i * 4);
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; ++i) {
      uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
      uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
#endif
  }

  void update(const uint8_t* p, size_t n) {
    if (n == 0 || p == nullptr) return;
    total += n;
    while (n > 0) {
      size_t take = 64 - buf_len;
      if (take > n) take = n;
      std::memcpy(buf + buf_len, p, take);
      buf_len += take; p += take; n -= take;
      if (buf_len == 64) { compress(buf); buf_len = 0; }
    }
  }

  void finish(uint8_t out[32]) {
    const uint64_t bits = total * 8ULL;
    uint8_t pad = 0x80;
    update(&pad, 1);
    pad = 0;
    while (buf_len != 56) update(&pad, 1);
    uint8_t len_b[8]{};
    store_be64(len_b, bits);
    update(len_b, 8);
    for (int i = 0; i < 8; ++i) store_be32(out + i * 4, h[i]);
  }
};

struct Sha512Ctx {
  uint64_t h[8] = {
    0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
  };
  uint8_t buf[128]{};
  size_t buf_len = 0;
  uint64_t total = 0;

  void compress(const uint8_t* blk) {
    uint64_t w[80]{};
    for (int i = 0; i < 16; ++i) w[i] = load_be64(blk + i * 8);
    for (int i = 16; i < 80; ++i) {
      uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
      uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 80; ++i) {
      uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
      uint64_t ch = (e & f) ^ ((~e) & g);
      uint64_t t1 = hh + S1 + ch + K512[i] + w[i];
      uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
      uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint64_t t2 = S0 + maj;
      hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
  }

  void update(const uint8_t* p, size_t n) {
    if (n == 0 || p == nullptr) return;
    total += n;
    while (n > 0) {
      size_t take = 128 - buf_len;
      if (take > n) take = n;
      std::memcpy(buf + buf_len, p, take);
      buf_len += take; p += take; n -= take;
      if (buf_len == 128) { compress(buf); buf_len = 0; }
    }
  }

  void finish(uint8_t out[64]) {
    const uint64_t bits_lo = total * 8ULL;
    const uint64_t bits_hi = total >> 61;
    uint8_t pad = 0x80;
    update(&pad, 1);
    pad = 0;
    while (buf_len != 112) update(&pad, 1);
    uint8_t len_b[16]{};
    store_be64(len_b, bits_hi);
    store_be64(len_b + 8, bits_lo);
    update(len_b, 16);
    for (int i = 0; i < 8; ++i) store_be64(out + i * 8, h[i]);
  }
};

}  // namespace

extern "C" {

BVM_API void bvm_secure_zero(void* ptr, size_t len) {
  if (ptr == nullptr || len == 0) return;
  volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
  while (len-- > 0) *p++ = 0;
}

BVM_API int bvm_ct_equal(const uint8_t* a, const uint8_t* b, size_t len) {
  if (len == 0) return 1;
  if (a == nullptr || b == nullptr) return 0;
  uint8_t diff = 0;
  for (size_t i = 0; i < len; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  return diff == 0 ? 1 : 0;
}

BVM_API int32_t bvm_sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
  if (out == nullptr || (len > 0 && data == nullptr)) return BVM_ERR_INVALID_ARG;
  Sha256Ctx ctx;
  ctx.update(data, len);
  ctx.finish(out);
  return BVM_OK;
}

BVM_API int32_t bvm_sha512(const uint8_t* data, size_t len, uint8_t out[64]) {
  if (out == nullptr || (len > 0 && data == nullptr)) return BVM_ERR_INVALID_ARG;
  Sha512Ctx ctx;
  ctx.update(data, len);
  ctx.finish(out);
  return BVM_OK;
}

BVM_API int32_t bvm_hmac_sha256(const uint8_t* key, size_t key_len,
                                const uint8_t* data, size_t data_len,
                                uint8_t out[32]) {
  if (out == nullptr || (key_len > 0 && key == nullptr) || (data_len > 0 && data == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  uint8_t k_pad[64]{};
  if (key_len > 64) {
    bvm_sha256(key, key_len, k_pad);
  } else if (key_len > 0) {
    std::memcpy(k_pad, key, key_len);
  }
  uint8_t ipad[64]{}, opad[64]{};
  for (size_t i = 0; i < 64; ++i) {
    ipad[i] = static_cast<uint8_t>(k_pad[i] ^ 0x36u);
    opad[i] = static_cast<uint8_t>(k_pad[i] ^ 0x5cu);
  }
  uint8_t inner[32]{};
  Sha256Ctx ci;
  ci.update(ipad, 64);
  ci.update(data, data_len);
  ci.finish(inner);
  Sha256Ctx co;
  co.update(opad, 64);
  co.update(inner, 32);
  co.finish(out);
  bvm_secure_zero(k_pad, sizeof(k_pad));
  bvm_secure_zero(ipad, sizeof(ipad));
  bvm_secure_zero(opad, sizeof(opad));
  bvm_secure_zero(inner, sizeof(inner));
  return BVM_OK;
}

BVM_API int32_t bvm_random_bytes(uint8_t* out, size_t len) {
  if (len == 0) return BVM_OK;
  if (out == nullptr) return BVM_ERR_INVALID_ARG;
  int fd = ::open("/dev/urandom", O_RDONLY);
  if (fd < 0) return BVM_ERR_CRYPTO_FAIL;
  size_t off = 0;
  while (off < len) {
    ssize_t r = ::read(fd, out + off, len - off);
    if (r <= 0) { ::close(fd); return BVM_ERR_CRYPTO_FAIL; }
    off += static_cast<size_t>(r);
  }
  ::close(fd);
  return BVM_OK;
}

}  // extern "C"
