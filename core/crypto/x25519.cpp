#include "bvm_crypto.h"
#include "crypto/ed25519_fe.hpp"

#include <cstring>

namespace {

using bvm_ed::Fe;

inline void fe_cswap(int swap, Fe& a, Fe& b) {
  const uint64_t mask = 0ULL - static_cast<uint64_t>(swap & 1);
  for (int i = 0; i < 5; ++i) {
    const uint64_t t = mask & (a.v[i] ^ b.v[i]);
    a.v[i] ^= t;
    b.v[i] ^= t;
  }
}

void x25519_ladder(const uint8_t scalar[32], const uint8_t u_in[32], uint8_t out[32]) {
  uint8_t e[32]{};
  std::memcpy(e, scalar, 32);
  e[0] &= 248u;
  e[31] &= 127u;
  e[31] |= 64u;

  uint8_t u[32]{};
  std::memcpy(u, u_in, 32);
  u[31] &= 127u;

  const Fe x1 = bvm_ed::fe_frombytes(u);
  Fe x2 = bvm_ed::fe_one();
  Fe z2 = bvm_ed::fe_zero();
  Fe x3 = x1;
  Fe z3 = bvm_ed::fe_one();
  const Fe a24{{121665ULL, 0ULL, 0ULL, 0ULL, 0ULL}};

  int swap = 0;
  for (int t = 254; t >= 0; --t) {
    const int kt = (e[t >> 3] >> (t & 7)) & 1;
    swap ^= kt;
    fe_cswap(swap, x2, x3);
    fe_cswap(swap, z2, z3);
    swap = kt;

    Fe a = bvm_ed::fe_add(x2, z2);
    Fe aa = bvm_ed::fe_sq(a);
    Fe b = bvm_ed::fe_sub(x2, z2);
    Fe bb = bvm_ed::fe_sq(b);
    Fe ee = bvm_ed::fe_sub(aa, bb);
    Fe c = bvm_ed::fe_add(x3, z3);
    Fe d = bvm_ed::fe_sub(x3, z3);
    Fe da = bvm_ed::fe_mul(d, a);
    Fe cb = bvm_ed::fe_mul(c, b);
    x3 = bvm_ed::fe_sq(bvm_ed::fe_add(da, cb));
    z3 = bvm_ed::fe_mul(x1, bvm_ed::fe_sq(bvm_ed::fe_sub(da, cb)));
    x2 = bvm_ed::fe_mul(aa, bb);
    z2 = bvm_ed::fe_mul(ee, bvm_ed::fe_add(aa, bvm_ed::fe_mul(a24, ee)));
  }
  fe_cswap(swap, x2, x3);
  fe_cswap(swap, z2, z3);

  Fe res = bvm_ed::fe_mul(x2, bvm_ed::fe_inv(z2));
  bvm_ed::fe_tobytes(out, res);
  bvm_secure_zero(e, sizeof(e));
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_x25519_scalarmult(const uint8_t scalar[32],
                                      const uint8_t u[32], uint8_t out[32]) {
  if (scalar == nullptr || u == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  x25519_ladder(scalar, u, out);
  uint8_t zero[32]{};
  if (bvm_ct_equal(out, zero, 32) == 1) return BVM_ERR_CRYPTO_FAIL;
  return BVM_OK;
}

BVM_API int32_t bvm_x25519_pubkey(const uint8_t scalar[32], uint8_t pk[32]) {
  static const uint8_t base[32] = {9};
  return bvm_x25519_scalarmult(scalar, base, pk);
}

}  // extern "C"
