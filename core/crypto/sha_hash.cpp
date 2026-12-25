#include "bvm_crypto.h"

#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace {

inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }
inline uint64_t rotr64(uint64_t x, uint64_t n) { return (x >> n) | (x << (64u - n)); }

inline uint32_t load_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
inline void store_be32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v >> 24); p[1] = static_cast<uint8_t>(v >> 16);
  p[2] = static_cast<uint8_t>(v >> 8);  p[3] = static_cast<uint8_t>(v);
}
inline uint64_t load_be64(const uint8_t* p) {
  return (static_cast<uint64_t>(load_be32(p)) << 32) | load_be32(p + 4);
}
inline void store_be64(uint8_t* p, uint64_t v) {
  store_be32(p, static_cast<uint32_t>(v >> 32));
  store_be32(p + 4, static_cast<uint32_t>(v));
}

constexpr uint32_t K256[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
  0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
  0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
  0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
  0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
  0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

constexpr uint64_t K512[80] = {
  0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
  0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
  0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
  0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
  0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
  0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
  0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
  0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
  0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
  0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
  0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
  0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
  0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
  0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
  0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
  0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
  0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
  0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
  0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
  0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

struct Sha256Ctx {
  uint32_t h[8] = {
    0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
    0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
  };
  uint8_t buf[64]{};
  size_t buf_len = 0;
  uint64_t total = 0;

  void compress(const uint8_t* blk) {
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
