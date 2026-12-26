#ifndef BVM_MLDSA_PACK_HPP
#define BVM_MLDSA_PACK_HPP

#include "crypto/mldsa_ntt.hpp"
#include <cstring>

namespace bvm_keccak {
struct Sponge { uint64_t s[25]{}; size_t rate = 136; size_t pos = 0; };
void absorb(Sponge& sp, const uint8_t* data, size_t len);
void finalize(Sponge& sp, uint8_t dom);
void squeeze(Sponge& sp, uint8_t* out, size_t out_len);
}  // namespace bvm_keccak

namespace bvm_mldsa {

inline void polyt1_pack(uint8_t r[320], const Poly& a) {
  for (size_t i = 0; i < 64; ++i) {
    r[5 * i + 0] = static_cast<uint8_t>(a.c[4 * i + 0]);
    r[5 * i + 1] = static_cast<uint8_t>((a.c[4 * i + 0] >> 8) | (a.c[4 * i + 1] << 2));
    r[5 * i + 2] = static_cast<uint8_t>((a.c[4 * i + 1] >> 6) | (a.c[4 * i + 2] << 4));
    r[5 * i + 3] = static_cast<uint8_t>((a.c[4 * i + 2] >> 4) | (a.c[4 * i + 3] << 6));
    r[5 * i + 4] = static_cast<uint8_t>(a.c[4 * i + 3] >> 2);
  }
}

inline void polyt1_unpack(Poly& r, const uint8_t a[320]) {
  for (size_t i = 0; i < 64; ++i) {
    r.c[4 * i + 0] = ((int32_t(a[5 * i + 0]) >> 0) | (int32_t(a[5 * i + 1]) << 8)) & 0x3ff;
    r.c[4 * i + 1] = ((int32_t(a[5 * i + 1]) >> 2) | (int32_t(a[5 * i + 2]) << 6)) & 0x3ff;
    r.c[4 * i + 2] = ((int32_t(a[5 * i + 2]) >> 4) | (int32_t(a[5 * i + 3]) << 4)) & 0x3ff;
    r.c[4 * i + 3] = ((int32_t(a[5 * i + 3]) >> 6) | (int32_t(a[5 * i + 4]) << 2)) & 0x3ff;
  }
}

inline void polyt0_pack(uint8_t r[416], const Poly& a) {
  int32_t t[8];
  for (size_t i = 0; i < 32; ++i) {
    for (size_t j = 0; j < 8; ++j) t[j] = (1 << (kD - 1)) - a.c[8 * i + j];
    r[13 * i + 0]  = static_cast<uint8_t>(t[0]);
    r[13 * i + 1]  = static_cast<uint8_t>((t[0] >> 8) | (t[1] << 5));
    r[13 * i + 2]  = static_cast<uint8_t>(t[1] >> 3);
    r[13 * i + 3]  = static_cast<uint8_t>((t[1] >> 11) | (t[2] << 2));
    r[13 * i + 4]  = static_cast<uint8_t>((t[2] >> 6) | (t[3] << 7));
    r[13 * i + 5]  = static_cast<uint8_t>(t[3] >> 1);
    r[13 * i + 6]  = static_cast<uint8_t>((t[3] >> 9) | (t[4] << 4));
    r[13 * i + 7]  = static_cast<uint8_t>(t[4] >> 4);
    r[13 * i + 8]  = static_cast<uint8_t>((t[4] >> 12) | (t[5] << 1));
    r[13 * i + 9]  = static_cast<uint8_t>((t[5] >> 7) | (t[6] << 6));
    r[13 * i + 10] = static_cast<uint8_t>(t[6] >> 2);
    r[13 * i + 11] = static_cast<uint8_t>((t[6] >> 10) | (t[7] << 3));
    r[13 * i + 12] = static_cast<uint8_t>(t[7] >> 5);
  }
}

inline void polyt0_unpack(Poly& r, const uint8_t a[416]) {
  for (size_t i = 0; i < 32; ++i) {
    const uint8_t* p = a + 13 * i;
    r.c[8 * i + 0] = (1 << (kD - 1)) - ((int32_t(p[0]) | (int32_t(p[1]) << 8)) & 0x1fff);
    r.c[8 * i + 1] = (1 << (kD - 1)) - (((int32_t(p[1]) >> 5) | (int32_t(p[2]) << 3) | (int32_t(p[3]) << 11)) & 0x1fff);
    r.c[8 * i + 2] = (1 << (kD - 1)) - (((int32_t(p[3]) >> 2) | (int32_t(p[4]) << 6)) & 0x1fff);
    r.c[8 * i + 3] = (1 << (kD - 1)) - (((int32_t(p[4]) >> 7) | (int32_t(p[5]) << 1) | (int32_t(p[6]) << 9)) & 0x1fff);
    r.c[8 * i + 4] = (1 << (kD - 1)) - (((int32_t(p[6]) >> 4) | (int32_t(p[7]) << 4) | (int32_t(p[8]) << 12)) & 0x1fff);
    r.c[8 * i + 5] = (1 << (kD - 1)) - (((int32_t(p[8]) >> 1) | (int32_t(p[9]) << 7)) & 0x1fff);
    r.c[8 * i + 6] = (1 << (kD - 1)) - (((int32_t(p[9]) >> 6) | (int32_t(p[10]) << 2) | (int32_t(p[11]) << 10)) & 0x1fff);
    r.c[8 * i + 7] = (1 << (kD - 1)) - (((int32_t(p[11]) >> 3) | (int32_t(p[12]) << 5)) & 0x1fff);
  }
}

inline void polyeta_pack(uint8_t r[128], const Poly& a) {
  for (size_t i = 0; i < 128; ++i) {
    const uint8_t t0 = static_cast<uint8_t>(kEta - a.c[2 * i + 0]);
    const uint8_t t1 = static_cast<uint8_t>(kEta - a.c[2 * i + 1]);
    r[i] = static_cast<uint8_t>(t0 | (t1 << 4));
  }
}

inline void polyeta_unpack(Poly& r, const uint8_t a[128]) {
  for (size_t i = 0; i < 128; ++i) {
    r.c[2 * i + 0] = kEta - static_cast<int32_t>(a[i] & 0x0fu);
    r.c[2 * i + 1] = kEta - static_cast<int32_t>(a[i] >> 4);
  }
}

inline void polyz_pack(uint8_t r[640], const Poly& a) {
  for (size_t i = 0; i < 128; ++i) {
    const uint32_t t0 = static_cast<uint32_t>(kGamma1 - a.c[2 * i + 0]);
    const uint32_t t1 = static_cast<uint32_t>(kGamma1 - a.c[2 * i + 1]);
    r[5 * i + 0] = static_cast<uint8_t>(t0);
    r[5 * i + 1] = static_cast<uint8_t>(t0 >> 8);
    r[5 * i + 2] = static_cast<uint8_t>((t0 >> 16) | (t1 << 4));
    r[5 * i + 3] = static_cast<uint8_t>(t1 >> 4);
    r[5 * i + 4] = static_cast<uint8_t>(t1 >> 12);
  }
}

inline void polyz_unpack(Poly& r, const uint8_t a[640]) {
  for (size_t i = 0; i < 128; ++i) {
    const uint32_t t0 = (uint32_t(a[5 * i + 0]) | (uint32_t(a[5 * i + 1]) << 8) | (uint32_t(a[5 * i + 2]) << 16)) & 0xfffffu;
    const uint32_t t1 = ((uint32_t(a[5 * i + 2]) >> 4) | (uint32_t(a[5 * i + 3]) << 4) | (uint32_t(a[5 * i + 4]) << 12)) & 0xfffffu;
    r.c[2 * i + 0] = kGamma1 - static_cast<int32_t>(t0);
    r.c[2 * i + 1] = kGamma1 - static_cast<int32_t>(t1);
  }
}

inline void polyw1_pack(uint8_t r[128], const Poly& a) {
  for (size_t i = 0; i < 128; ++i) {
    r[i] = static_cast<uint8_t>((a.c[2 * i + 0] & 15) | ((a.c[2 * i + 1] & 15) << 4));
  }
}

inline void poly_uniform(Poly& a, const uint8_t seed[32], uint16_t nonce) {
  bvm_keccak::Sponge sp;
  sp.rate = 168;
  uint8_t nb[2]{static_cast<uint8_t>(nonce & 0xffu), static_cast<uint8_t>(nonce >> 8)};
  bvm_keccak::absorb(sp, seed, 32);
  bvm_keccak::absorb(sp, nb, 2);
  bvm_keccak::finalize(sp, 0x1fu);
  size_t ctr = 0;
  uint8_t b[3]{};
  while (ctr < kN) {
    bvm_keccak::squeeze(sp, b, 3);
    const uint32_t t = (uint32_t(b[0]) | (uint32_t(b[1]) << 8) | (uint32_t(b[2]) << 16)) & 0x7fffffu;
    if (t < static_cast<uint32_t>(kQ)) a.c[ctr++] = static_cast<int32_t>(t);
  }
}

inline void poly_uniform_eta(Poly& a, const uint8_t seed[64], uint16_t nonce) {
  bvm_keccak::Sponge sp;
  sp.rate = 136;
  uint8_t nb[2]{static_cast<uint8_t>(nonce & 0xffu), static_cast<uint8_t>(nonce >> 8)};
  bvm_keccak::absorb(sp, seed, 64);
  bvm_keccak::absorb(sp, nb, 2);
  bvm_keccak::finalize(sp, 0x1fu);
  size_t ctr = 0;
  uint8_t byte = 0;
  while (ctr < kN) {
    bvm_keccak::squeeze(sp, &byte, 1);
    const uint32_t t0 = byte & 0x0fu, t1 = byte >> 4;
    if (t0 < 9u) a.c[ctr++] = kEta - static_cast<int32_t>(t0);
    if (ctr < kN && t1 < 9u) a.c[ctr++] = kEta - static_cast<int32_t>(t1);
  }
}

inline void poly_uniform_gamma1(Poly& a, const uint8_t seed[64], uint16_t nonce) {
  bvm_keccak::Sponge sp;
  sp.rate = 136;
  uint8_t nb[2]{static_cast<uint8_t>(nonce & 0xffu), static_cast<uint8_t>(nonce >> 8)};
  bvm_keccak::absorb(sp, seed, 64);
  bvm_keccak::absorb(sp, nb, 2);
  bvm_keccak::finalize(sp, 0x1fu);
  uint8_t buf[640]{};
  bvm_keccak::squeeze(sp, buf, sizeof(buf));
  polyz_unpack(a, buf);
}

inline void poly_challenge(Poly& c, const uint8_t seed[48]) {
  bvm_keccak::Sponge sp;
  sp.rate = 136;
  bvm_keccak::absorb(sp, seed, 48);
  bvm_keccak::finalize(sp, 0x1fu);
  uint8_t sb[8]{};
  bvm_keccak::squeeze(sp, sb, 8);
  uint64_t signs = 0;
  for (int i = 0; i < 8; ++i) signs |= uint64_t(sb[i]) << (i * 8);
  std::memset(c.c, 0, sizeof(c.c));
  uint8_t b = 0;
  for (size_t i = kN - kTau; i < kN; ++i) {
    do { bvm_keccak::squeeze(sp, &b, 1); } while (b > i);
    c.c[i] = c.c[b];
    c.c[b] = static_cast<int32_t>(1 - 2 * static_cast<int32_t>(signs & 1u));
    signs >>= 1;
  }
}

}  // namespace bvm_mldsa

#endif  // BVM_MLDSA_PACK_HPP
