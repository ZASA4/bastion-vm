#include "bvm_kms.h"
#include "bvm_crypto.h"

#include <cstring>

namespace {

// Constant-time multiplication in GF(2^8) with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
inline uint8_t gf_mul(uint8_t a, uint8_t b) {
  uint8_t p = 0;
  for (int i = 0; i < 8; ++i) {
    uint8_t mask = static_cast<uint8_t>(-(b & 1u));
    p ^= static_cast<uint8_t>(a & mask);
    uint8_t hi = static_cast<uint8_t>(-(a >> 7));
    a = static_cast<uint8_t>((a << 1) ^ (0x1bu & hi));
    b >>= 1;
  }
  return p;
}

inline uint8_t gf_inv(uint8_t a) {
  // a^254 via addition chain in GF(2^8) (a != 0).
  uint8_t r = 1;
  uint8_t base = a;
  for (int i = 0; i < 8; ++i) {
    if (i > 0) r = gf_mul(r, base);  // bits 1..7 of 254 (0b11111110)
    base = gf_mul(base, base);
  }
  return r;
}

inline uint8_t eval_poly(const uint8_t* coeffs, uint8_t degree_plus_1, uint8_t x) {
  uint8_t acc = 0;
  for (int i = static_cast<int>(degree_plus_1) - 1; i >= 0; --i) {
    acc = static_cast<uint8_t>(gf_mul(acc, x) ^ coeffs[i]);
  }
  return acc;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_shamir_split(const uint8_t secret[32],
                                 uint8_t threshold,
                                 uint8_t total_shares,
                                 const uint8_t rng_seed[32],
                                 bvm_shamir_share_t* out_shares) {
  if (secret == nullptr || rng_seed == nullptr || out_shares == nullptr) return BVM_ERR_INVALID_ARG;
  if (threshold < 2 || threshold > total_shares || total_shares > BVM_SHAMIR_MAX_SHARES) {
    return BVM_ERR_INVALID_ARG;
  }
  for (uint8_t s = 0; s < total_shares; ++s) {
    out_shares[s].index = static_cast<uint8_t>(s + 1u);
    std::memset(out_shares[s].value, 0, BVM_SHAMIR_SECRET_LEN);
  }
  uint8_t coeffs[BVM_SHAMIR_MAX_SHARES]{};
  uint8_t prk[32]{};
  bvm_hkdf_extract(nullptr, 0, rng_seed, 32, prk);
  for (size_t b = 0; b < BVM_SHAMIR_SECRET_LEN; ++b) {
    coeffs[0] = secret[b];
    uint8_t info[8] = {'s', 'h', 'a', 'm', 'i', 'r', static_cast<uint8_t>(b), 0};
    bvm_hkdf_expand(prk, info, sizeof(info), coeffs + 1, static_cast<size_t>(threshold - 1u));
    // Ensure highest coefficient is non-zero so degree is strictly t-1.
    if (coeffs[threshold - 1u] == 0) coeffs[threshold - 1u] = 1u;
    for (uint8_t s = 0; s < total_shares; ++s) {
      out_shares[s].value[b] = eval_poly(coeffs, threshold, out_shares[s].index);
    }
  }
  bvm_secure_zero(coeffs, sizeof(coeffs));
  bvm_secure_zero(prk, sizeof(prk));
  return BVM_OK;
}

BVM_API int32_t bvm_shamir_combine(const bvm_shamir_share_t* shares,
                                   uint8_t count,
                                   uint8_t out_secret[32]) {
  if (shares == nullptr || out_secret == nullptr || count < 2 || count > BVM_SHAMIR_MAX_SHARES) {
    return BVM_ERR_INVALID_ARG;
  }
  for (uint8_t i = 0; i < count; ++i) {
    if (shares[i].index == 0) return BVM_ERR_INVALID_ARG;
    for (uint8_t j = static_cast<uint8_t>(i + 1u); j < count; ++j) {
      if (shares[i].index == shares[j].index) return BVM_ERR_INVALID_ARG;
    }
  }
  // Precompute Lagrange basis coefficients l_i(0) = prod_{j!=i} x_j / (x_j ^ x_i).
  uint8_t lagrange[BVM_SHAMIR_MAX_SHARES]{};
  for (uint8_t i = 0; i < count; ++i) {
    uint8_t num = 1;
    uint8_t den = 1;
    for (uint8_t j = 0; j < count; ++j) {
      if (i == j) continue;
      num = gf_mul(num, shares[j].index);
      den = gf_mul(den, static_cast<uint8_t>(shares[j].index ^ shares[i].index));
    }
    lagrange[i] = gf_mul(num, gf_inv(den));
  }
  for (size_t b = 0; b < BVM_SHAMIR_SECRET_LEN; ++b) {
    uint8_t acc = 0;
    for (uint8_t i = 0; i < count; ++i) {
      acc ^= gf_mul(shares[i].value[b], lagrange[i]);
    }
    out_secret[b] = acc;
  }
  bvm_secure_zero(lagrange, sizeof(lagrange));
  return BVM_OK;
}

}  // extern "C"
