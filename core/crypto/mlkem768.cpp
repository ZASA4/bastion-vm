#include "bvm_pqc.h"
#include "bvm_crypto.h"
#include "crypto/mlkem_ntt.hpp"

#include <cstring>

namespace {

using namespace bvm_mlkem;

void sample_ntt(Poly& a, const uint8_t rho[32], uint8_t j_idx, uint8_t i_idx) {
  bvm_keccak::Sponge sp;
  sp.rate = 168u;
  uint8_t seed[34]{};
  std::memcpy(seed, rho, 32);
  seed[32] = j_idx;
  seed[33] = i_idx;
  bvm_keccak::absorb(sp, seed, 34u);
  bvm_keccak::finalize(sp, 0x1fu);
  size_t ctr = 0;
  uint8_t b[3]{};
  while (ctr < kN) {
    bvm_keccak::squeeze(sp, b, 3u);
    const uint16_t d1 = static_cast<uint16_t>(b[0]) | (static_cast<uint16_t>(b[1] & 0x0fu) << 8);
    const uint16_t d2 = static_cast<uint16_t>(b[1] >> 4) | (static_cast<uint16_t>(b[2]) << 4);
    if (d1 < kQ) a.c[ctr++] = static_cast<int16_t>(d1);
    if (d2 < kQ && ctr < kN) a.c[ctr++] = static_cast<int16_t>(d2);
  }
  bvm_secure_zero(&sp, sizeof(sp));
}

void prf_cbd2(Poly& p, const uint8_t sigma[32], uint8_t nonce) {
  uint8_t in[33]{};
  std::memcpy(in, sigma, 32);
  in[32] = nonce;
  uint8_t buf[128]{};
  bvm_shake256(in, sizeof(in), buf, sizeof(buf));
  sample_cbd2(p, buf);
  bvm_secure_zero(in, sizeof(in));
  bvm_secure_zero(buf, sizeof(buf));
}

void k_pke_keygen(const uint8_t d[32], uint8_t ek[BVM_MLKEM768_PK_BYTES], uint8_t dk_pke[1152]) {
  uint8_t g_in[33]{}, g_out[64]{};
  std::memcpy(g_in, d, 32);
  g_in[32] = static_cast<uint8_t>(kK);
  bvm_sha3_512(g_in, sizeof(g_in), g_out);
  const uint8_t* rho = g_out;
  const uint8_t* sigma = g_out + 32;

  PolyVec s, e, t;
  uint8_t nonce = 0;
  for (size_t i = 0; i < kK; ++i) prf_cbd2(s.v[i], sigma, nonce++);
  for (size_t i = 0; i < kK; ++i) prf_cbd2(e.v[i], sigma, nonce++);
  for (size_t i = 0; i < kK; ++i) { ntt(s.v[i]); ntt(e.v[i]); }

  for (size_t i = 0; i < kK; ++i) {
    Poly acc{};
    for (size_t j = 0; j < kK; ++j) {
      Poly aij{};
      sample_ntt(aij, rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
      basemul_add(acc, aij, s.v[j]);
    }
    poly_add(t.v[i], acc, e.v[i]);
  }
  for (size_t i = 0; i < kK; ++i) {
    encode_12(ek + i * 384u, t.v[i]);
    encode_12(dk_pke + i * 384u, s.v[i]);
  }
  std::memcpy(ek + 1152u, rho, 32u);
  bvm_secure_zero(g_in, sizeof(g_in));
  bvm_secure_zero(g_out, sizeof(g_out));
  bvm_secure_zero(&s, sizeof(s));
  bvm_secure_zero(&e, sizeof(e));
}

void k_pke_encrypt(const uint8_t ek[BVM_MLKEM768_PK_BYTES], const uint8_t m[32],
                   const uint8_t r_seed[32], uint8_t ct[BVM_MLKEM768_CT_BYTES]) {
  PolyVec t_hat, r, e1, u;
  for (size_t i = 0; i < kK; ++i) decode_12(t_hat.v[i], ek + i * 384u);
  const uint8_t* rho = ek + 1152u;
  uint8_t nonce = 0;
  for (size_t i = 0; i < kK; ++i) prf_cbd2(r.v[i], r_seed, nonce++);
  for (size_t i = 0; i < kK; ++i) prf_cbd2(e1.v[i], r_seed, nonce++);
  Poly e2{}, mu{}, v{};
  prf_cbd2(e2, r_seed, nonce);
  for (size_t i = 0; i < kK; ++i) ntt(r.v[i]);

  for (size_t i = 0; i < kK; ++i) {
    Poly acc{};
    for (size_t j = 0; j < kK; ++j) {
      Poly aji{};
      sample_ntt(aji, rho, static_cast<uint8_t>(i), static_cast<uint8_t>(j));
      basemul_add(acc, aji, r.v[j]);
    }
    inv_ntt(acc);
    poly_add(u.v[i], acc, e1.v[i]);
  }
  Poly tv{};
  for (size_t j = 0; j < kK; ++j) basemul_add(tv, t_hat.v[j], r.v[j]);
  inv_ntt(tv);
  decode_compressed(mu, m, 1u);
  poly_add(v, tv, e2);
  poly_add(v, v, mu);

  for (size_t i = 0; i < kK; ++i) encode_compressed(ct + i * 320u, u.v[i], 10u);
  encode_compressed(ct + 960u, v, 4u);
  bvm_secure_zero(&r, sizeof(r));
  bvm_secure_zero(&e1, sizeof(e1));
  bvm_secure_zero(&e2, sizeof(e2));
}

void k_pke_decrypt(const uint8_t dk_pke[1152], const uint8_t ct[BVM_MLKEM768_CT_BYTES], uint8_t m[32]) {
  PolyVec s_hat, u;
  Poly v{}, inner{}, w{};
  for (size_t i = 0; i < kK; ++i) {
    decode_12(s_hat.v[i], dk_pke + i * 384u);
    decode_compressed(u.v[i], ct + i * 320u, 10u);
    ntt(u.v[i]);
    basemul_add(inner, s_hat.v[i], u.v[i]);
  }
  decode_compressed(v, ct + 960u, 4u);
  inv_ntt(inner);
  poly_sub(w, v, inner);
  encode_compressed(m, w, 1u);
  bvm_secure_zero(&s_hat, sizeof(s_hat));
}

bool valid_pk_modulus(const uint8_t pk[BVM_MLKEM768_PK_BYTES]) {
  for (size_t i = 0; i < kK; ++i) {
    Poly p{};
    decode_12(p, pk + i * 384u);
    for (size_t j = 0; j < kN; ++j) {
      if (p.c[j] >= kQ) return false;
    }
  }
  return true;
}

void hybrid_combine(const uint8_t x_ss[32], const uint8_t pq_ss[32],
                    const uint8_t x_ct[32], const uint8_t x_pk[32], uint8_t out_ss[32]) {
  uint8_t buf[128]{};
  std::memcpy(buf + 0, x_ss, 32);
  std::memcpy(buf + 32, pq_ss, 32);
  std::memcpy(buf + 64, x_ct, 32);
  std::memcpy(buf + 96, x_pk, 32);
  bvm_sha3_256(buf, sizeof(buf), out_ss);
  bvm_secure_zero(buf, sizeof(buf));
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_mlkem768_keygen_derand(const uint8_t coins[BVM_MLKEM768_SEED_BYTES],
                                           uint8_t pk[BVM_MLKEM768_PK_BYTES],
                                           uint8_t sk[BVM_MLKEM768_SK_BYTES]) {
  if (coins == nullptr || pk == nullptr || sk == nullptr) return BVM_ERR_INVALID_ARG;
  k_pke_keygen(coins, pk, sk);
  std::memcpy(sk + 1152u, pk, BVM_MLKEM768_PK_BYTES);
  bvm_sha3_256(pk, BVM_MLKEM768_PK_BYTES, sk + 2336u);
  std::memcpy(sk + 2368u, coins + 32u, 32u);
  return BVM_OK;
}

BVM_API int32_t bvm_mlkem768_keygen(uint8_t pk[BVM_MLKEM768_PK_BYTES],
                                    uint8_t sk[BVM_MLKEM768_SK_BYTES]) {
  if (pk == nullptr || sk == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t coins[BVM_MLKEM768_SEED_BYTES]{};
  if (bvm_random_bytes(coins, sizeof(coins)) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  const int32_t rc = bvm_mlkem768_keygen_derand(coins, pk, sk);
  bvm_secure_zero(coins, sizeof(coins));
  return rc;
}

BVM_API int32_t bvm_mlkem768_encaps_derand(const uint8_t pk[BVM_MLKEM768_PK_BYTES],
                                           const uint8_t coins[32],
                                           uint8_t ct[BVM_MLKEM768_CT_BYTES],
                                           uint8_t ss[BVM_MLKEM768_SS_BYTES]) {
  if (pk == nullptr || coins == nullptr || ct == nullptr || ss == nullptr) return BVM_ERR_INVALID_ARG;
  if (!valid_pk_modulus(pk)) return BVM_ERR_CRYPTO_FAIL;
  uint8_t g_in[64]{}, g_out[64]{};
  std::memcpy(g_in, coins, 32u);
  bvm_sha3_256(pk, BVM_MLKEM768_PK_BYTES, g_in + 32u);
  bvm_sha3_512(g_in, sizeof(g_in), g_out);
  k_pke_encrypt(pk, coins, g_out + 32u, ct);
  std::memcpy(ss, g_out, 32u);
  bvm_secure_zero(g_in, sizeof(g_in));
  bvm_secure_zero(g_out, sizeof(g_out));
  return BVM_OK;
}

BVM_API int32_t bvm_mlkem768_encaps(const uint8_t pk[BVM_MLKEM768_PK_BYTES],
                                    uint8_t ct[BVM_MLKEM768_CT_BYTES],
                                    uint8_t ss[BVM_MLKEM768_SS_BYTES]) {
  if (pk == nullptr || ct == nullptr || ss == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t coins[32]{};
  if (bvm_random_bytes(coins, sizeof(coins)) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  const int32_t rc = bvm_mlkem768_encaps_derand(pk, coins, ct, ss);
  bvm_secure_zero(coins, sizeof(coins));
  return rc;
}

BVM_API int32_t bvm_mlkem768_decaps(const uint8_t ct[BVM_MLKEM768_CT_BYTES],
                                    const uint8_t sk[BVM_MLKEM768_SK_BYTES],
                                    uint8_t ss[BVM_MLKEM768_SS_BYTES]) {
  if (ct == nullptr || sk == nullptr || ss == nullptr) return BVM_ERR_INVALID_ARG;
  const uint8_t* ek = sk + 1152u;
  const uint8_t* h_pk = sk + 2336u;
  const uint8_t* z = sk + 2368u;
  uint8_t m_p[32]{}, g_in[64]{}, g_out[64]{}, ct_p[BVM_MLKEM768_CT_BYTES]{};
  uint8_t j_in[32u + BVM_MLKEM768_CT_BYTES]{}, k_bar[32]{};
  k_pke_decrypt(sk, ct, m_p);
  std::memcpy(g_in, m_p, 32u);
  std::memcpy(g_in + 32u, h_pk, 32u);
  bvm_sha3_512(g_in, sizeof(g_in), g_out);
  k_pke_encrypt(ek, m_p, g_out + 32u, ct_p);
  std::memcpy(j_in, z, 32u);
  std::memcpy(j_in + 32u, ct, BVM_MLKEM768_CT_BYTES);
  bvm_shake256(j_in, sizeof(j_in), k_bar, 32u);
  const int eq = bvm_ct_equal(ct, ct_p, BVM_MLKEM768_CT_BYTES);
  const uint8_t mask = static_cast<uint8_t>(-eq);  // 0xff if equal, 0x00 if implicit reject
  for (size_t i = 0; i < 32u; ++i) {
    ss[i] = static_cast<uint8_t>((g_out[i] & mask) | (k_bar[i] & static_cast<uint8_t>(~mask)));
  }
  bvm_secure_zero(m_p, sizeof(m_p));
  bvm_secure_zero(g_in, sizeof(g_in));
  bvm_secure_zero(g_out, sizeof(g_out));
  bvm_secure_zero(j_in, sizeof(j_in));
  bvm_secure_zero(k_bar, sizeof(k_bar));
  return BVM_OK;
}

BVM_API int32_t bvm_hybrid_kem_keygen(uint8_t pk[BVM_HYBRID_KEM_PK_BYTES],
                                      uint8_t sk[BVM_HYBRID_KEM_SK_BYTES]) {
  if (pk == nullptr || sk == nullptr) return BVM_ERR_INVALID_ARG;
  if (bvm_random_bytes(sk, 32u) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  if (bvm_x25519_pubkey(sk, pk) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  return bvm_mlkem768_keygen(pk + 32u, sk + 32u);
}

BVM_API int32_t bvm_hybrid_kem_encaps(const uint8_t pk[BVM_HYBRID_KEM_PK_BYTES],
                                      uint8_t ct[BVM_HYBRID_KEM_CT_BYTES],
                                      uint8_t ss[BVM_HYBRID_KEM_SS_BYTES]) {
  if (pk == nullptr || ct == nullptr || ss == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t eph_sk[32]{}, x_ss[32]{}, pq_ss[32]{};
  if (bvm_random_bytes(eph_sk, 32u) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  int32_t rc = bvm_x25519_pubkey(eph_sk, ct);
  if (rc == BVM_OK) rc = bvm_x25519_scalarmult(eph_sk, pk, x_ss);
  if (rc == BVM_OK) rc = bvm_mlkem768_encaps(pk + 32u, ct + 32u, pq_ss);
  if (rc == BVM_OK) hybrid_combine(x_ss, pq_ss, ct, pk, ss);
  bvm_secure_zero(eph_sk, sizeof(eph_sk));
  bvm_secure_zero(x_ss, sizeof(x_ss));
  bvm_secure_zero(pq_ss, sizeof(pq_ss));
  return rc;
}

BVM_API int32_t bvm_hybrid_kem_decaps(const uint8_t ct[BVM_HYBRID_KEM_CT_BYTES],
                                      const uint8_t sk[BVM_HYBRID_KEM_SK_BYTES],
                                      const uint8_t pk[BVM_HYBRID_KEM_PK_BYTES],
                                      uint8_t ss[BVM_HYBRID_KEM_SS_BYTES]) {
  if (ct == nullptr || sk == nullptr || pk == nullptr || ss == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t x_ss[32]{}, pq_ss[32]{};
  int32_t rc = bvm_x25519_scalarmult(sk, ct, x_ss);
  if (rc == BVM_OK) rc = bvm_mlkem768_decaps(ct + 32u, sk + 32u, pq_ss);
  if (rc == BVM_OK) hybrid_combine(x_ss, pq_ss, ct, pk, ss);
  bvm_secure_zero(x_ss, sizeof(x_ss));
  bvm_secure_zero(pq_ss, sizeof(pq_ss));
  return rc;
}

}  // extern "C"
