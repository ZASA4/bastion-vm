#include "bvm_pqc.h"
#include "bvm_crypto.h"

#include <cstring>

namespace bvm_keccak {

struct Sponge {
  uint64_t s[25]{};
  size_t rate = 136;
  size_t pos = 0;
};

static constexpr uint64_t kRC[24] = {
  0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
  0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
  0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
  0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
  0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
  0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
static constexpr int kRotc[24] = {
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};
static constexpr int kPiln[24] = {
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

inline uint64_t rotl64(uint64_t x, int n) {
  return (x << n) | (x >> (64 - n));
}

void keccak_f1600(uint64_t st[25]) {
  uint64_t bc[5]{};
  for (int r = 0; r < 24; ++r) {
    for (int i = 0; i < 5; ++i) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (int i = 0; i < 5; ++i) {
      const uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    uint64_t t = st[1];
    for (int i = 0; i < 24; ++i) {
      const int j = kPiln[i];
      bc[0] = st[j];
      st[j] = rotl64(t, kRotc[i]);
      t = bc[0];
    }
    for (int j = 0; j < 25; j += 5) {
      for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
      for (int i = 0; i < 5; ++i) {
        st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
      }
    }
    st[0] ^= kRC[r];
  }
}

inline void xor_byte(uint64_t st[25], size_t idx, uint8_t b) {
  st[idx >> 3] ^= static_cast<uint64_t>(b) << ((idx & 7u) * 8u);
}

inline uint8_t get_byte(const uint64_t st[25], size_t idx) {
  return static_cast<uint8_t>((st[idx >> 3] >> ((idx & 7u) * 8u)) & 0xffu);
}

void absorb(Sponge& sp, const uint8_t* data, size_t len) {
  if (len == 0 || data == nullptr) return;
  for (size_t i = 0; i < len; ++i) {
    xor_byte(sp.s, sp.pos++, data[i]);
    if (sp.pos == sp.rate) {
      keccak_f1600(sp.s);
      sp.pos = 0;
    }
  }
}

void finalize(Sponge& sp, uint8_t dom) {
  xor_byte(sp.s, sp.pos, dom);
  xor_byte(sp.s, sp.rate - 1u, 0x80u);
  keccak_f1600(sp.s);
  sp.pos = 0;
}

void squeeze(Sponge& sp, uint8_t* out, size_t out_len) {
  if (out_len == 0 || out == nullptr) return;
  for (size_t i = 0; i < out_len; ++i) {
    if (sp.pos == sp.rate) {
      keccak_f1600(sp.s);
      sp.pos = 0;
    }
    out[i] = get_byte(sp.s, sp.pos++);
  }
}

void sponge_once(size_t rate, uint8_t dom, const uint8_t* in, size_t in_len,
                 uint8_t* out, size_t out_len) {
  Sponge sp;
  sp.rate = rate;
  absorb(sp, in, in_len);
  finalize(sp, dom);
  squeeze(sp, out, out_len);
  bvm_secure_zero(&sp, sizeof(sp));
}

}  // namespace bvm_keccak

extern "C" {

BVM_API int32_t bvm_sha3_256(const uint8_t* data, size_t len, uint8_t out[32]) {
  if (out == nullptr || (len > 0 && data == nullptr)) return BVM_ERR_INVALID_ARG;
  bvm_keccak::sponge_once(136u, 0x06u, data, len, out, 32u);
  return BVM_OK;
}

BVM_API int32_t bvm_sha3_512(const uint8_t* data, size_t len, uint8_t out[64]) {
  if (out == nullptr || (len > 0 && data == nullptr)) return BVM_ERR_INVALID_ARG;
  bvm_keccak::sponge_once(72u, 0x06u, data, len, out, 64u);
  return BVM_OK;
}

BVM_API int32_t bvm_shake128(const uint8_t* data, size_t len, uint8_t* out, size_t out_len) {
  if ((len > 0 && data == nullptr) || (out_len > 0 && out == nullptr)) return BVM_ERR_INVALID_ARG;
  bvm_keccak::sponge_once(168u, 0x1fu, data, len, out, out_len);
  return BVM_OK;
}

BVM_API int32_t bvm_shake256(const uint8_t* data, size_t len, uint8_t* out, size_t out_len) {
  if ((len > 0 && data == nullptr) || (out_len > 0 && out == nullptr)) return BVM_ERR_INVALID_ARG;
  bvm_keccak::sponge_once(136u, 0x1fu, data, len, out, out_len);
  return BVM_OK;
}

}  // extern "C"
