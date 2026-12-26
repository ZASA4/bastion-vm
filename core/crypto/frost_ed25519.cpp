#include "bvm_frost.h"
#include "bvm_crypto.h"
#include "crypto/frost_scalar.hpp"

#include <cstring>
#include <vector>

namespace {

using bvm_ed::Point;
using namespace bvm_frost_sc;

bool valid_ids(const bvm_frost_nonce_commit_t* list, size_t n, uint8_t max_n) {
  if (!list || n == 0u || n > BVM_FROST_MAX_N) return false;
  uint32_t seen = 0u;
  for (size_t i = 0; i < n; ++i) {
    const uint8_t id = list[i].id;
    if (id == 0u || id > max_n) return false;
    const uint32_t bit = 1u << (id - 1u);
    if ((seen & bit) != 0u) return false;
    seen |= bit;
  }
  return true;
}

void compute_rho(uint8_t out[32], uint8_t id,
                 const bvm_frost_nonce_commit_t* list, size_t count,
                 const uint8_t* msg, size_t msg_len) {
  std::vector<uint8_t> buf;
  static const char kTag[] = "BVM-FROST-ED25519-RHO-V1";
  buf.reserve(sizeof(kTag) + 1u + count * 65u + msg_len);
  buf.insert(buf.end(), kTag, kTag + sizeof(kTag) - 1u);
  buf.push_back(id);
  if (msg_len > 0u && msg != nullptr) buf.insert(buf.end(), msg, msg + msg_len);
  for (size_t i = 0; i < count; ++i) {
    buf.push_back(list[i].id);
    buf.insert(buf.end(), list[i].hide_point, list[i].hide_point + 32);
    buf.insert(buf.end(), list[i].bind_point, list[i].bind_point + 32);
  }
  uint8_t h[64]{};
  bvm_sha512(buf.data(), buf.size(), h);
  bvm_ed_int::sc_reduce(out, h);
  bvm_secure_zero(h, sizeof(h));
}

bool compute_group_r(Point& out_r, const bvm_frost_nonce_commit_t* list, size_t count,
                     const uint8_t* msg, size_t msg_len) {
  Point acc = bvm_ed::pt_zero();
  for (size_t i = 0; i < count; ++i) {
    Point d, e;
    if (!bvm_ed::pt_decode(d, list[i].hide_point) || bvm_ed_int::is_small_order(d)) return false;
    if (!bvm_ed::pt_decode(e, list[i].bind_point) || bvm_ed_int::is_small_order(e)) return false;
    uint8_t rho[32]{};
    compute_rho(rho, list[i].id, list, count, msg, msg_len);
    acc = bvm_ed::pt_add(acc, bvm_ed::pt_add(d, pt_mul(rho, e)));
  }
  if (bvm_ed_int::is_small_order(acc)) return false;
  out_r = acc;
  return true;
}

void eval_poly(uint8_t out[32], const uint8_t coeffs[][32], uint8_t t, uint8_t x) {
  uint8_t sx[32]{}, acc[32]{};
  sc_from_u64(sx, x);
  for (int k = static_cast<int>(t) - 1; k >= 0; --k) {
    bvm_ed_int::sc_muladd(acc, acc, sx, coeffs[k]);
  }
  std::memcpy(out, acc, 32);
}

bool verify_partial_internal(const bvm_frost_keypkg_t* pkg, const bvm_frost_sig_share_t* share,
                             const bvm_frost_nonce_commit_t* list, size_t count,
                             const uint8_t* msg, size_t msg_len,
                             const uint8_t r_enc[32], const uint8_t ids[BVM_FROST_MAX_N]) {
  if (!bvm_ed_int::sc_is_canonical(share->z)) return false;
  size_t cidx = count;
  for (size_t i = 0; i < count; ++i) if (list[i].id == share->id) { cidx = i; break; }
  if (cidx == count || share->id == 0u || share->id > pkg->num_participants) return false;
  Point d, e, yi;
  if (!bvm_ed::pt_decode(d, list[cidx].hide_point) || !bvm_ed::pt_decode(e, list[cidx].bind_point) ||
      !bvm_ed::pt_decode(yi, pkg->all_verify_shares[share->id - 1u])) return false;
  uint8_t rho[32]{}, c[32]{}, lam[32]{}, lc[32]{}, lb[32]{}, rb[32]{};
  compute_rho(rho, share->id, list, count, msg, msg_len);
  bvm_ed_int::hash_k(c, r_enc, pkg->group_pk, msg, msg_len);
  lagrange_coeff(lam, share->id, ids, count);
  sc_mul(lc, lam, c);
  Point lhs = bvm_ed_int::pt_base_mul(share->z);
  Point rhs = bvm_ed::pt_add(bvm_ed::pt_add(d, pt_mul(rho, e)), pt_mul(lc, yi));
  bvm_ed::pt_encode(lb, lhs); bvm_ed::pt_encode(rb, rhs);
  return bvm_ct_equal(lb, rb, 32) == 1;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_frost_dkg_deal(uint8_t dealer_id, uint8_t t, uint8_t n, const uint8_t seed[32],
                                   bvm_frost_vss_commit_t* out_commit, bvm_frost_share_t* out_shares) {
  if (!seed || !out_commit || !out_shares || dealer_id == 0u || dealer_id > n ||
      t < 2u || t > n || n > BVM_FROST_MAX_N) return BVM_ERR_INVALID_ARG;
  std::memset(out_commit, 0, sizeof(*out_commit));
  out_commit->dealer_id = dealer_id;
  out_commit->threshold = t;
  uint8_t coeffs[BVM_FROST_MAX_N][32]{};
  for (uint8_t k = 0; k < t; ++k) {
    sc_hash_seed(seed, "BVM-FROST-COEFF", k, coeffs[k]);
    bvm_ed::pt_encode(out_commit->commits[k], bvm_ed_int::pt_base_mul(coeffs[k]));
  }
  for (uint8_t j = 1; j <= n; ++j) {
    out_shares[j - 1u].dealer_id = dealer_id;
    out_shares[j - 1u].receiver_id = j;
    eval_poly(out_shares[j - 1u].scalar, coeffs, t, j);
  }
  bvm_secure_zero(coeffs, sizeof(coeffs));
  return BVM_OK;
}

BVM_API int32_t bvm_frost_dkg_verify_share(const bvm_frost_share_t* share,
                                           const bvm_frost_vss_commit_t* commit) {
  if (!share || !commit || share->dealer_id != commit->dealer_id ||
      share->receiver_id == 0u || share->receiver_id > BVM_FROST_MAX_N ||
      commit->threshold < 2u || commit->threshold > BVM_FROST_MAX_N) return BVM_ERR_INVALID_ARG;
  if (!bvm_ed_int::sc_is_canonical(share->scalar)) return BVM_ERR_AUTH_FAIL;
  Point lhs = bvm_ed_int::pt_base_mul(share->scalar);
  Point rhs = bvm_ed::pt_zero();
  uint8_t sx[32]{}, xp[32]{};
  sc_from_u64(sx, share->receiver_id);
  xp[0] = 1u;
  for (uint8_t k = 0; k < commit->threshold; ++k) {
    Point ck;
    if (!bvm_ed::pt_decode(ck, commit->commits[k])) return BVM_ERR_AUTH_FAIL;
    rhs = bvm_ed::pt_add(rhs, pt_mul(xp, ck));
    sc_mul(xp, xp, sx);
  }
  uint8_t lb[32]{}, rb[32]{};
  bvm_ed::pt_encode(lb, lhs); bvm_ed::pt_encode(rb, rhs);
  return bvm_ct_equal(lb, rb, 32) ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

BVM_API int32_t bvm_frost_dkg_finalize(uint8_t my_id, uint8_t t, uint8_t n,
                                       const bvm_frost_share_t* shares_for_me,
                                       const bvm_frost_vss_commit_t* all_commits,
                                       bvm_frost_keypkg_t* out_pkg) {
  if (!shares_for_me || !all_commits || !out_pkg || my_id == 0u || my_id > n ||
      t < 2u || t > n || n > BVM_FROST_MAX_N) return BVM_ERR_INVALID_ARG;
  std::memset(out_pkg, 0, sizeof(*out_pkg));
  out_pkg->id = my_id; out_pkg->threshold = t; out_pkg->num_participants = n;
  Point gpk = bvm_ed::pt_zero();
  for (uint8_t i = 0; i < n; ++i) {
    if (bvm_frost_dkg_verify_share(&shares_for_me[i], &all_commits[i]) != BVM_OK) return BVM_ERR_AUTH_FAIL;
    sc_add(out_pkg->secret_share, out_pkg->secret_share, shares_for_me[i].scalar);
    Point c0;
    if (!bvm_ed::pt_decode(c0, all_commits[i].commits[0])) return BVM_ERR_AUTH_FAIL;
    gpk = bvm_ed::pt_add(gpk, c0);
  }
  bvm_ed::pt_encode(out_pkg->group_pk, gpk);
  bvm_ed::pt_encode(out_pkg->verify_share, bvm_ed_int::pt_base_mul(out_pkg->secret_share));
  // Compute every participant's public verification share Y_j = sum_i sum_k j^k C_{i,k}
  for (uint8_t j = 1; j <= n; ++j) {
    Point yj = bvm_ed::pt_zero();
    uint8_t sj[32]{}; sc_from_u64(sj, j);
    for (uint8_t i = 0; i < n; ++i) {
      uint8_t xp[32]{}; xp[0] = 1u;
      for (uint8_t k = 0; k < t; ++k) {
        Point ck;
        if (!bvm_ed::pt_decode(ck, all_commits[i].commits[k])) return BVM_ERR_AUTH_FAIL;
        yj = bvm_ed::pt_add(yj, pt_mul(xp, ck));
        sc_mul(xp, xp, sj);
      }
    }
    bvm_ed::pt_encode(out_pkg->all_verify_shares[j - 1u], yj);
  }
  return BVM_OK;
}

BVM_API int32_t bvm_frost_commit(const bvm_frost_keypkg_t* pkg, const uint8_t rng_seed[32],
                                 bvm_frost_nonce_secret_t* out_secret, bvm_frost_nonce_commit_t* out_commit) {
  if (!pkg || !rng_seed || !out_secret || !out_commit) return BVM_ERR_INVALID_ARG;
  out_secret->id = pkg->id; out_commit->id = pkg->id;
  sc_hash_seed(rng_seed, "BVM-FROST-D", pkg->id, out_secret->d);
  sc_hash_seed(rng_seed, "BVM-FROST-E", pkg->id, out_secret->e);
  bvm_ed::pt_encode(out_commit->hide_point, bvm_ed_int::pt_base_mul(out_secret->d));
  bvm_ed::pt_encode(out_commit->bind_point, bvm_ed_int::pt_base_mul(out_secret->e));
  return BVM_OK;
}

BVM_API int32_t bvm_frost_sign_share(const bvm_frost_keypkg_t* pkg, const bvm_frost_nonce_secret_t* nonce,
                                     const bvm_frost_nonce_commit_t* commit_list, size_t commit_count,
                                     const uint8_t* msg, size_t msg_len, bvm_frost_sig_share_t* out_share) {
  if (!pkg || !nonce || !out_share || (msg_len > 0u && !msg) ||
      !valid_ids(commit_list, commit_count, pkg->num_participants) ||
      commit_count < pkg->threshold) return BVM_ERR_INVALID_ARG;
  Point gr;
  if (!compute_group_r(gr, commit_list, commit_count, msg, msg_len)) return BVM_ERR_AUTH_FAIL;
  uint8_t r_enc[32]{}, rho[32]{}, c[32]{}, lam[32]{}, ids[BVM_FROST_MAX_N]{};
  bvm_ed::pt_encode(r_enc, gr);
  for (size_t i = 0; i < commit_count; ++i) ids[i] = commit_list[i].id;
  compute_rho(rho, pkg->id, commit_list, commit_count, msg, msg_len);
  bvm_ed_int::hash_k(c, r_enc, pkg->group_pk, msg, msg_len);
  lagrange_coeff(lam, pkg->id, ids, commit_count);
  uint8_t k_i[32]{}, lc[32]{};
  bvm_ed_int::sc_muladd(k_i, nonce->e, rho, nonce->d);
  sc_mul(lc, lam, c);
  out_share->id = pkg->id;
  bvm_ed_int::sc_muladd(out_share->z, lc, pkg->secret_share, k_i);
  bvm_secure_zero(k_i, 32);
  return BVM_OK;
}

BVM_API int32_t bvm_frost_verify_sig_share(const bvm_frost_keypkg_t* any_pkg,
                                           const bvm_frost_sig_share_t* sig_share,
                                           const bvm_frost_nonce_commit_t* commit_list, size_t commit_count,
                                           const uint8_t* msg, size_t msg_len) {
  if (!any_pkg || !sig_share || (msg_len > 0u && !msg) ||
      !valid_ids(commit_list, commit_count, any_pkg->num_participants)) return BVM_ERR_INVALID_ARG;
  Point gr;
  if (!compute_group_r(gr, commit_list, commit_count, msg, msg_len)) return BVM_ERR_AUTH_FAIL;
  uint8_t r_enc[32]{}, ids[BVM_FROST_MAX_N]{};
  bvm_ed::pt_encode(r_enc, gr);
  for (size_t i = 0; i < commit_count; ++i) ids[i] = commit_list[i].id;
  return verify_partial_internal(any_pkg, sig_share, commit_list, commit_count, msg, msg_len, r_enc, ids)
             ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

BVM_API int32_t bvm_frost_aggregate(const bvm_frost_keypkg_t* any_pkg,
                                    const bvm_frost_nonce_commit_t* commit_list,
                                    const bvm_frost_sig_share_t* sig_shares, size_t count,
                                    const uint8_t* msg, size_t msg_len,
                                    uint8_t out_sig[64], uint8_t* out_blamed_id) {
  if (out_blamed_id) *out_blamed_id = 0u;
  if (!any_pkg || !sig_shares || !out_sig || (msg_len > 0u && !msg) ||
      !valid_ids(commit_list, count, any_pkg->num_participants) || count < any_pkg->threshold) {
    return BVM_ERR_INVALID_ARG;
  }
  Point gr;
  if (!compute_group_r(gr, commit_list, count, msg, msg_len)) return BVM_ERR_AUTH_FAIL;
  uint8_t r_enc[32]{}, ids[BVM_FROST_MAX_N]{}, s_acc[32]{};
  bvm_ed::pt_encode(r_enc, gr);
  for (size_t i = 0; i < count; ++i) ids[i] = commit_list[i].id;
  for (size_t i = 0; i < count; ++i) {
    if (!verify_partial_internal(any_pkg, &sig_shares[i], commit_list, count, msg, msg_len, r_enc, ids)) {
      if (out_blamed_id) *out_blamed_id = sig_shares[i].id;
      return BVM_ERR_AUTH_FAIL;
    }
    sc_add(s_acc, s_acc, sig_shares[i].z);
  }
  std::memcpy(out_sig, r_enc, 32);
  std::memcpy(out_sig + 32, s_acc, 32);
  return bvm_ed25519_verify(msg, msg_len, any_pkg->group_pk, out_sig);
}

}  // extern "C"
