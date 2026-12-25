#include "bvm_crypto.h"
#include "crypto/ed25519_internal.hpp"

#include <cstring>
#include <vector>

extern "C" {

BVM_API int32_t bvm_ed25519_keypair(const uint8_t seed[32],
                                    uint8_t pk[32], uint8_t sk[64]) {
  if (seed == nullptr || pk == nullptr || sk == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t h[64]{};
  bvm_sha512(seed, 32, h);
  h[0] &= 248u;
  h[31] &= 127u;
  h[31] |= 64u;
  bvm_ed::Point a = bvm_ed_int::pt_base_mul(h);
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
  bvm_ed_int::sc_reduce(r, rh);
  bvm_ed::Point rp = bvm_ed_int::pt_base_mul(r);
  bvm_ed::pt_encode(sig, rp);

  uint8_t k[32]{};
  bvm_ed_int::hash_k(k, sig, sk + 32, msg, msg_len);
  bvm_ed_int::sc_muladd(sig + 32, k, az, r);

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
  if (!bvm_ed_int::sc_is_canonical(sig + 32)) return BVM_ERR_AUTH_FAIL;
  bvm_ed::Point a, r;
  if (!bvm_ed::pt_decode(a, pk)) return BVM_ERR_AUTH_FAIL;
  if (bvm_ed_int::is_small_order(a)) return BVM_ERR_AUTH_FAIL;
  if (!bvm_ed::pt_decode(r, sig)) return BVM_ERR_AUTH_FAIL;
  if (bvm_ed_int::is_small_order(r)) return BVM_ERR_AUTH_FAIL;

  uint8_t k[32]{};
  bvm_ed_int::hash_k(k, sig, pk, msg, msg_len);
  bvm_ed::Point lhs = bvm_ed_int::pt_base_mul(sig + 32);
  bvm_ed::Point rhs = bvm_ed::pt_add(r, bvm_ed_int::pt_neg(bvm_ed_int::pt_straus_neg_mul(k, a)));
  uint8_t lb[32]{}, rb[32]{};
  bvm_ed::pt_encode(lb, lhs);
  bvm_ed::pt_encode(rb, rhs);
  return bvm_ct_equal(lb, rb, 32) ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

}  // extern "C"
