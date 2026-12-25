#include "bvm_crypto.h"
#include "crypto/ed25519_fe.hpp"

#include <cstring>
#include <vector>

namespace {

using bvm_ed::u128;

// Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493
constexpr uint64_t SC_L[4] = {
  0x5812631a5cf5d3edULL,
  0x14def9dea2f79cd6ULL,
  0x0000000000000000ULL,
  0x1000000000000000ULL
};

bool sc_is_canonical(const uint8_t s[32]) {
  if ((s[31] & 0xe0u) != 0) {
    // Could still be >= L; check full 256-bit comparison below.
  }
  uint64_t v[4]{};
  for (int i = 0; i < 4; ++i) v[i] = bvm_ed::load_le64(s + i * 8);
  for (int i = 3; i >= 0; --i) {
    if (v[i] < SC_L[i]) return true;
    if (v[i] > SC_L[i]) return false;
  }
  return false;  // equal to L -> non-canonical
}

void sc_sub_L_if_ge(uint64_t x[5]) {
  bool ge = (x[4] > 0);
  if (!ge) {
    ge = true;
    for (int i = 3; i >= 0; --i) {
      if (x[i] < SC_L[i]) { ge = false; break; }
      if (x[i] > SC_L[i]) { ge = true; break; }
    }
  }
  if (!ge) return;
  __int128 borrow = 0;
  for (int i = 0; i < 4; ++i) {
    __int128 d = static_cast<__int128>(x[i]) - static_cast<__int128>(SC_L[i]) - borrow;
    if (d < 0) { d += (static_cast<__int128>(1) << 64); borrow = 1; }
    else { borrow = 0; }
    x[i] = static_cast<uint64_t>(d);
  }
  x[4] = static_cast<uint64_t>(static_cast<__int128>(x[4]) - borrow);
}

void sc_reduce(uint8_t out[32], const uint8_t in[64]) {
  // Bit-by-bit modular reduction: impossible to overflow, deterministic time.
  uint64_t acc[5]{};
  for (int bit = 511; bit >= 0; --bit) {
    uint64_t carry = 0;
    for (int i = 0; i < 5; ++i) {
      uint64_t nc = acc[i] >> 63;
      acc[i] = (acc[i] << 1) | carry;
      carry = nc;
    }
    acc[0] |= (in[bit >> 3] >> (bit & 7)) & 1u;
    sc_sub_L_if_ge(acc);
  }
  for (int i = 0; i < 4; ++i) std::memcpy(out + i * 8, &acc[i], 8);
}

void sc_muladd(uint8_t out[32], const uint8_t a[32], const uint8_t b[32], const uint8_t c[32]) {
  uint64_t av[4]{}, bv[4]{}, cv[4]{};
  for (int i = 0; i < 4; ++i) {
    av[i] = bvm_ed::load_le64(a + i * 8);
    bv[i] = bvm_ed::load_le64(b + i * 8);
    cv[i] = bvm_ed::load_le64(c + i * 8);
  }
  uint64_t prod[8]{};
  for (int i = 0; i < 4; ++i) {
    u128 carry = 0;
    for (int j = 0; j < 4; ++j) {
      u128 cur = static_cast<u128>(prod[i + j]) + static_cast<u128>(av[i]) * bv[j] + carry;
      prod[i + j] = static_cast<uint64_t>(cur);
      carry = cur >> 64;
    }
    prod[i + 4] = static_cast<uint64_t>(carry);
  }
  u128 carry = 0;
  for (int i = 0; i < 4; ++i) {
    u128 cur = static_cast<u128>(prod[i]) + cv[i] + carry;
    prod[i] = static_cast<uint64_t>(cur);
    carry = cur >> 64;
  }
  for (int i = 4; i < 8; ++i) {
    u128 cur = static_cast<u128>(prod[i]) + carry;
    prod[i] = static_cast<uint64_t>(cur);
    carry = cur >> 64;
  }
  uint8_t wide[64]{};
  for (int i = 0; i < 8; ++i) std::memcpy(wide + i * 8, &prod[i], 8);
  sc_reduce(out, wide);
}

bool is_small_order(const bvm_ed::Point& p) {
  bvm_ed::Point q = bvm_ed::pt_add(p, p);
  q = bvm_ed::pt_add(q, q);
  q = bvm_ed::pt_add(q, q);  // [8]P
  return bvm_ed::fe_is_zero(q.x);
}

void hash_k(uint8_t k[32], const uint8_t r[32], const uint8_t pk[32],
            const uint8_t* msg, size_t msg_len) {
  std::vector<uint8_t> buf;
  buf.reserve(64 + msg_len);
  buf.insert(buf.end(), r, r + 32);
  buf.insert(buf.end(), pk, pk + 32);
  if (msg_len > 0 && msg != nullptr) buf.insert(buf.end(), msg, msg + msg_len);
  uint8_t h[64]{};
  bvm_sha512(buf.data(), buf.size(), h);
  sc_reduce(k, h);
  bvm_secure_zero(h, sizeof(h));
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_ed25519_keypair(const uint8_t seed[32],
                                    uint8_t pk[32], uint8_t sk[64]) {
  if (seed == nullptr || pk == nullptr || sk == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t h[64]{};
  bvm_sha512(seed, 32, h);
  h[0] &= 248u;
  h[31] &= 127u;
  h[31] |= 64u;
  bvm_ed::Point a = bvm_ed::pt_scalarmult(bvm_ed::pt_base(), h);
  bvm_ed::pt_encode(pk, a);
  std::memcpy(sk, seed, 32);
  std::memcpy(sk + 32, pk, 32);
  bvm_secure_zero(h, sizeof(h));
  return BVM_OK;
}

BVM_API int32_t bvm_ed25519_sign(const uint8_t* msg, size_t msg_len,
                                 const uint8_t sk[64], uint8_t sig[64]) {
  if (sk == nullptr || sig == nullptr || (msg_len > 0 && msg == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  uint8_t az[64]{};
  bvm_sha512(sk, 32, az);
  az[0] &= 248u;
  az[31] &= 127u;
  az[31] |= 64u;

  std::vector<uint8_t> rbuf;
  rbuf.reserve(32 + msg_len);
  rbuf.insert(rbuf.end(), az + 32, az + 64);
  if (msg_len > 0 && msg != nullptr) rbuf.insert(rbuf.end(), msg, msg + msg_len);
  uint8_t rh[64]{}, r[32]{};
  bvm_sha512(rbuf.data(), rbuf.size(), rh);
  sc_reduce(r, rh);
  bvm_ed::Point rp = bvm_ed::pt_scalarmult(bvm_ed::pt_base(), r);
  bvm_ed::pt_encode(sig, rp);

  uint8_t k[32]{};
  hash_k(k, sig, sk + 32, msg, msg_len);
  sc_muladd(sig + 32, k, az, r);

  bvm_secure_zero(az, sizeof(az));
  bvm_secure_zero(rh, sizeof(rh));
  bvm_secure_zero(r, sizeof(r));
  bvm_secure_zero(k, sizeof(k));
  bvm_secure_zero(rbuf.data(), rbuf.size());
  return BVM_OK;
}

BVM_API int32_t bvm_ed25519_verify(const uint8_t* msg, size_t msg_len,
                                   const uint8_t pk[32], const uint8_t sig[64]) {
  if (pk == nullptr || sig == nullptr || (msg_len > 0 && msg == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  if (!sc_is_canonical(sig + 32)) return BVM_ERR_AUTH_FAIL;
  bvm_ed::Point a, r;
  if (!bvm_ed::pt_decode(a, pk)) return BVM_ERR_AUTH_FAIL;
  if (is_small_order(a)) return BVM_ERR_AUTH_FAIL;  // torsion-point rejection
  if (!bvm_ed::pt_decode(r, sig)) return BVM_ERR_AUTH_FAIL;
  if (is_small_order(r)) return BVM_ERR_AUTH_FAIL;

  uint8_t k[32]{};
  hash_k(k, sig, pk, msg, msg_len);
  bvm_ed::Point lhs = bvm_ed::pt_scalarmult(bvm_ed::pt_base(), sig + 32);
  bvm_ed::Point rhs = bvm_ed::pt_add(r, bvm_ed::pt_scalarmult(a, k));
  uint8_t lb[32]{}, rb[32]{};
  bvm_ed::pt_encode(lb, lhs);
  bvm_ed::pt_encode(rb, rhs);
  return bvm_ct_equal(lb, rb, 32) ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

}  // extern "C"
