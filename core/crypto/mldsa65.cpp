#include "bvm_mldsa.h"
#include "bvm_crypto.h"
#include "crypto/mldsa_pack.hpp"

#include <cstring>

namespace {

using namespace bvm_mldsa;

void shake256_h(const uint8_t* a, size_t al, const uint8_t* b, size_t bl,
                const uint8_t* c, size_t cl, uint8_t* out, size_t out_len) {
  bvm_keccak::Sponge sp; sp.rate = 136;
  if (al > 0) bvm_keccak::absorb(sp, a, al);
  if (bl > 0) bvm_keccak::absorb(sp, b, bl);
  if (cl > 0) bvm_keccak::absorb(sp, c, cl);
  bvm_keccak::finalize(sp, 0x1fu); bvm_keccak::squeeze(sp, out, out_len);
  bvm_secure_zero(&sp, sizeof(sp));
}
void expand_mat(Poly mat[kK][kL], const uint8_t rho[32]) {
  for (size_t i = 0; i < kK; ++i)
    for (size_t j = 0; j < kL; ++j)
      poly_uniform(mat[i][j], rho, static_cast<uint16_t>((i << 8) + j));
}
void pack_pk(uint8_t pk[BVM_MLDSA65_PK_BYTES], const uint8_t rho[32], const Poly t1[kK]) {
  std::memcpy(pk, rho, 32);
  for (size_t i = 0; i < kK; ++i) polyt1_pack(pk + 32 + i * 320, t1[i]);
}
void pack_sk(uint8_t sk[BVM_MLDSA65_SK_BYTES], const uint8_t rho[32], const uint8_t key[32],
             const uint8_t tr[64], const Poly s1[kL], const Poly s2[kK], const Poly t0[kK]) {
  size_t off = 0;
  std::memcpy(sk + off, rho, 32); off += 32;
  std::memcpy(sk + off, key, 32); off += 32;
  std::memcpy(sk + off, tr, 64);  off += 64;
  for (size_t i = 0; i < kL; ++i) { polyeta_pack(sk + off, s1[i]); off += 128; }
  for (size_t i = 0; i < kK; ++i) { polyeta_pack(sk + off, s2[i]); off += 128; }
  for (size_t i = 0; i < kK; ++i) { polyt0_pack(sk + off, t0[i]);  off += 416; }
}
void unpack_sk(uint8_t rho[32], uint8_t key[32], uint8_t tr[64],
               Poly s1[kL], Poly s2[kK], Poly t0[kK], const uint8_t sk[BVM_MLDSA65_SK_BYTES]) {
  size_t off = 0;
  std::memcpy(rho, sk + off, 32); off += 32;
  std::memcpy(key, sk + off, 32); off += 32;
  std::memcpy(tr,  sk + off, 64); off += 64;
  for (size_t i = 0; i < kL; ++i) { polyeta_unpack(s1[i], sk + off); off += 128; }
  for (size_t i = 0; i < kK; ++i) { polyeta_unpack(s2[i], sk + off); off += 128; }
  for (size_t i = 0; i < kK; ++i) { polyt0_unpack(t0[i], sk + off);  off += 416; }
}
void pack_sig(uint8_t sig[BVM_MLDSA65_SIG_BYTES], const uint8_t c_tilde[48],
              const Poly z[kL], const Poly h[kK]) {
  std::memcpy(sig, c_tilde, 48);
  size_t off = 48, k = 0;
  for (size_t i = 0; i < kL; ++i) { polyz_pack(sig + off, z[i]); off += 640; }
  std::memset(sig + off, 0, kOmega + kK);
  for (size_t i = 0; i < kK; ++i) {
    for (size_t j = 0; j < kN; ++j) if (h[i].c[j] != 0) sig[off + k++] = static_cast<uint8_t>(j);
    sig[off + kOmega + i] = static_cast<uint8_t>(k);
  }
}
bool unpack_sig(uint8_t c_tilde[48], Poly z[kL], Poly h[kK], const uint8_t sig[BVM_MLDSA65_SIG_BYTES]) {
  std::memcpy(c_tilde, sig, 48);
  size_t off = 48, k = 0;
  for (size_t i = 0; i < kL; ++i) { polyz_unpack(z[i], sig + off); off += 640; }
  for (size_t i = 0; i < kK; ++i) {
    std::memset(h[i].c, 0, sizeof(h[i].c));
    const size_t end = sig[off + kOmega + i];
    if (end < k || end > kOmega) return false;
    for (size_t j = k; j < end; ++j) {
      if (j > k && sig[off + j] <= sig[off + j - 1]) return false;
      h[i].c[sig[off + j]] = 1;
    }
    k = end;
  }
  for (size_t j = k; j < kOmega; ++j) if (sig[off + j] != 0) return false;
  return true;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_mldsa65_keygen_derand(const uint8_t seed[32],
    uint8_t pk[BVM_MLDSA65_PK_BYTES], uint8_t sk[BVM_MLDSA65_SK_BYTES]) {
  if (!seed || !pk || !sk) return BVM_ERR_INVALID_ARG;
  uint8_t dom[2]{static_cast<uint8_t>(kK), static_cast<uint8_t>(kL)};
  uint8_t buf[128]{};
  shake256_h(seed, 32, dom, 2, nullptr, 0, buf, 128);
  const uint8_t* rho = buf;
  const uint8_t* rhoprime = buf + 32;
  const uint8_t* key = buf + 96;
  Poly mat[kK][kL]; expand_mat(mat, rho);
  Poly s1[kL], s1hat[kL], s2[kK], t1[kK], t0[kK];
  for (size_t i = 0; i < kL; ++i) { poly_uniform_eta(s1[i], rhoprime, static_cast<uint16_t>(i)); s1hat[i] = s1[i]; ntt(s1hat[i]); }
  for (size_t i = 0; i < kK; ++i) { poly_uniform_eta(s2[i], rhoprime, static_cast<uint16_t>(kL + i)); }
  for (size_t i = 0; i < kK; ++i) {
    Poly acc{};
    for (size_t j = 0; j < kL; ++j) {
      Poly tmp; poly_pointwise_mont(tmp, mat[i][j], s1hat[j]);
      poly_add(acc, acc, tmp);
    }
    poly_reduce(acc); inv_ntt_tomont(acc);
    poly_add(acc, acc, s2[i]); poly_caddq(acc);
    for (size_t j = 0; j < kN; ++j) power2round(acc.c[j], t1[i].c[j], t0[i].c[j]);
  }
  pack_pk(pk, rho, t1);
  uint8_t tr[64]{};
  shake256_h(pk, BVM_MLDSA65_PK_BYTES, nullptr, 0, nullptr, 0, tr, 64);
  pack_sk(sk, rho, key, tr, s1, s2, t0);
  bvm_secure_zero(buf, sizeof(buf));
  bvm_secure_zero(s1, sizeof(s1));
  bvm_secure_zero(s2, sizeof(s2));
  return BVM_OK;
}

BVM_API int32_t bvm_mldsa65_keygen(uint8_t pk[BVM_MLDSA65_PK_BYTES], uint8_t sk[BVM_MLDSA65_SK_BYTES]) {
  uint8_t seed[32]{};
  if (bvm_random_bytes(seed, 32) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  const int32_t rc = bvm_mldsa65_keygen_derand(seed, pk, sk);
  bvm_secure_zero(seed, sizeof(seed));
  return rc;
}

BVM_API int32_t bvm_mldsa65_sign_derand(const uint8_t* msg, size_t msg_len,
    const uint8_t sk[BVM_MLDSA65_SK_BYTES], const uint8_t rnd[32], uint8_t sig[BVM_MLDSA65_SIG_BYTES]) {
  if (!sk || !rnd || !sig || (msg_len > 0 && !msg)) return BVM_ERR_INVALID_ARG;
  uint8_t rho[32]{}, key[32]{}, tr[64]{}, mu[64]{}, rhoprime[64]{}, c_tilde[48]{};
  Poly s1[kL], s2[kK], t0[kK];
  unpack_sk(rho, key, tr, s1, s2, t0, sk);
  shake256_h(tr, 64, msg, msg_len, nullptr, 0, mu, 64);
  shake256_h(key, 32, rnd, 32, mu, 64, rhoprime, 64);
  Poly mat[kK][kL]; expand_mat(mat, rho);
  for (size_t i = 0; i < kL; ++i) ntt(s1[i]);
  for (size_t i = 0; i < kK; ++i) { ntt(s2[i]); ntt(t0[i]); }
  uint16_t nonce = 0;
  Poly y[kL], z[kL], w1[kK], w0[kK], h[kK];
  uint8_t w1_buf[kK * 128]{};
  for (int iter = 0; iter < 512; ++iter) {
    Poly yhat[kL];
    for (size_t i = 0; i < kL; ++i) {
      poly_uniform_gamma1(y[i], rhoprime, nonce++);
      yhat[i] = y[i]; ntt(yhat[i]);
    }
    for (size_t i = 0; i < kK; ++i) {
      Poly acc{};
      for (size_t j = 0; j < kL; ++j) {
        Poly tmp; poly_pointwise_mont(tmp, mat[i][j], yhat[j]);
        poly_add(acc, acc, tmp);
      }
      poly_reduce(acc); inv_ntt_tomont(acc); poly_caddq(acc);
      for (size_t j = 0; j < kN; ++j) decompose(acc.c[j], w1[i].c[j], w0[i].c[j]);
      polyw1_pack(w1_buf + i * 128, w1[i]);
    }
    shake256_h(mu, 64, w1_buf, sizeof(w1_buf), nullptr, 0, c_tilde, 48);
    Poly cp; poly_challenge(cp, c_tilde); ntt(cp);
    bool ok = true;
    for (size_t i = 0; i < kL && ok; ++i) {
      poly_pointwise_mont(z[i], cp, s1[i]); inv_ntt_tomont(z[i]);
      poly_add(z[i], z[i], y[i]); poly_reduce(z[i]);
      if (!poly_chknorm(z[i], kGamma1 - kBeta)) ok = false;
    }
    if (!ok) continue;
    size_t hint_cnt = 0;
    for (size_t i = 0; i < kK && ok; ++i) {
      Poly tmp; poly_pointwise_mont(tmp, cp, s2[i]); inv_ntt_tomont(tmp);
      poly_sub(w0[i], w0[i], tmp); poly_reduce(w0[i]);
      if (!poly_chknorm(w0[i], kGamma2 - kBeta)) { ok = false; break; }
      poly_pointwise_mont(tmp, cp, t0[i]); inv_ntt_tomont(tmp); poly_reduce(tmp);
      if (!poly_chknorm(tmp, kGamma2)) { ok = false; break; }
      poly_add(w0[i], w0[i], tmp);
      for (size_t j = 0; j < kN; ++j) {
        h[i].c[j] = make_hint(w0[i].c[j], w1[i].c[j]);
        hint_cnt += static_cast<size_t>(h[i].c[j]);
      }
      if (hint_cnt > kOmega) ok = false;
    }
    if (!ok) continue;
    pack_sig(sig, c_tilde, z, h);
    bvm_secure_zero(key, sizeof(key)); bvm_secure_zero(rhoprime, sizeof(rhoprime));
    return BVM_OK;
  }
  return BVM_ERR_CRYPTO_FAIL;
}

BVM_API int32_t bvm_mldsa65_sign(const uint8_t* msg, size_t msg_len,
    const uint8_t sk[BVM_MLDSA65_SK_BYTES], uint8_t sig[BVM_MLDSA65_SIG_BYTES]) {
  uint8_t rnd[32]{};
  if (bvm_random_bytes(rnd, 32) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  const int32_t rc = bvm_mldsa65_sign_derand(msg, msg_len, sk, rnd, sig);
  bvm_secure_zero(rnd, sizeof(rnd));
  return rc;
}

BVM_API int32_t bvm_mldsa65_verify(const uint8_t* msg, size_t msg_len,
    const uint8_t pk[BVM_MLDSA65_PK_BYTES], const uint8_t sig[BVM_MLDSA65_SIG_BYTES]) {
  if (!pk || !sig || (msg_len > 0 && !msg)) return BVM_ERR_INVALID_ARG;
  uint8_t rho[32]{}, c_tilde[48]{}, c2[48]{}, tr[64]{}, mu[64]{};
  Poly t1[kK], z[kL], h[kK];
  std::memcpy(rho, pk, 32);
  for (size_t i = 0; i < kK; ++i) polyt1_unpack(t1[i], pk + 32 + i * 320);
  if (!unpack_sig(c_tilde, z, h, sig)) return BVM_ERR_AUTH_FAIL;
  for (size_t i = 0; i < kL; ++i) if (!poly_chknorm(z[i], kGamma1 - kBeta)) return BVM_ERR_AUTH_FAIL;
  shake256_h(pk, BVM_MLDSA65_PK_BYTES, nullptr, 0, nullptr, 0, tr, 64);
  shake256_h(tr, 64, msg, msg_len, nullptr, 0, mu, 64);
  Poly cp; poly_challenge(cp, c_tilde); ntt(cp);
  Poly mat[kK][kL]; expand_mat(mat, rho);
  for (size_t i = 0; i < kL; ++i) ntt(z[i]);
  uint8_t w1_buf[kK * 128]{};
  for (size_t i = 0; i < kK; ++i) {
    Poly acc{};
    for (size_t j = 0; j < kL; ++j) {
      Poly tmp; poly_pointwise_mont(tmp, mat[i][j], z[j]);
      poly_add(acc, acc, tmp);
    }
    poly_shiftl(t1[i]); ntt(t1[i]);
    Poly ct; poly_pointwise_mont(ct, cp, t1[i]);
    poly_sub(acc, acc, ct); poly_reduce(acc); inv_ntt_tomont(acc); poly_caddq(acc);
    for (size_t j = 0; j < kN; ++j) acc.c[j] = use_hint(acc.c[j], static_cast<uint8_t>(h[i].c[j]));
    polyw1_pack(w1_buf + i * 128, acc);
  }
  shake256_h(mu, 64, w1_buf, sizeof(w1_buf), nullptr, 0, c2, 48);
  return bvm_ct_equal(c_tilde, c2, 48) ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

BVM_API int32_t bvm_hybrid_sig_keygen_derand(const uint8_t ed_seed[32], const uint8_t pq_seed[32],
    uint8_t pk[BVM_HYBRID_SIG_PK_BYTES], uint8_t sk[BVM_HYBRID_SIG_SK_BYTES]) {
  if (!ed_seed || !pq_seed || !pk || !sk) return BVM_ERR_INVALID_ARG;
  if (bvm_ed25519_keypair(ed_seed, pk, sk) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  return bvm_mldsa65_keygen_derand(pq_seed, pk + 32, sk + 64);
}
BVM_API int32_t bvm_hybrid_sig_keygen(uint8_t pk[BVM_HYBRID_SIG_PK_BYTES], uint8_t sk[BVM_HYBRID_SIG_SK_BYTES]) {
  uint8_t es[32]{}, ps[32]{};
  if (bvm_random_bytes(es, 32) != BVM_OK || bvm_random_bytes(ps, 32) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  const int32_t rc = bvm_hybrid_sig_keygen_derand(es, ps, pk, sk);
  bvm_secure_zero(es, 32); bvm_secure_zero(ps, 32);
  return rc;
}
BVM_API int32_t bvm_hybrid_sig_sign(const uint8_t* msg, size_t msg_len,
    const uint8_t sk[BVM_HYBRID_SIG_SK_BYTES], uint8_t sig[BVM_HYBRID_SIG_BYTES]) {
  if (!sk || !sig || (msg_len > 0 && !msg)) return BVM_ERR_INVALID_ARG;
  if (bvm_ed25519_sign(msg, msg_len, sk, sig) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  return bvm_mldsa65_sign(msg, msg_len, sk + 64, sig + 64);
}
BVM_API int32_t bvm_hybrid_sig_verify(const uint8_t* msg, size_t msg_len,
    const uint8_t pk[BVM_HYBRID_SIG_PK_BYTES], const uint8_t sig[BVM_HYBRID_SIG_BYTES]) {
  if (!pk || !sig || (msg_len > 0 && !msg)) return BVM_ERR_INVALID_ARG;
  const int32_t r1 = bvm_ed25519_verify(msg, msg_len, pk, sig);
  const int32_t r2 = bvm_mldsa65_verify(msg, msg_len, pk + 32, sig + 64);
  return (r1 == BVM_OK && r2 == BVM_OK) ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

}  // extern "C"
