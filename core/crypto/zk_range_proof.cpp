#include "bvm_zk_proof.h"
#include "bvm_crypto.h"
#include "crypto/ed25519_internal.hpp"
#include "crypto/frost_scalar.hpp"

#include <cstring>
#include <vector>

namespace {

using bvm_ed::Point;
using bvm_frost_sc::sc_add; using bvm_frost_sc::sc_sub; using bvm_frost_sc::sc_mul;
using bvm_frost_sc::sc_neg; using bvm_frost_sc::sc_from_u64;
void sc_pow2(uint8_t out[32], uint32_t bit) { std::memset(out, 0, 32); out[bit >> 3] = static_cast<uint8_t>(1u << (bit & 7u)); }
void hash_scalar(const uint8_t* d, size_t n, uint8_t out[32]) {
  uint8_t h[64]{}; bvm_sha512(d, n, h); bvm_ed_int::sc_reduce(out, h); bvm_secure_zero(h, sizeof(h));
}
void derive_scalar(const uint8_t seed[32], const char* tag, uint32_t idx, uint8_t out[32]) {
  uint8_t buf[64]{}; std::memcpy(buf, seed, 32);
  const size_t tl = std::strlen(tag); std::memcpy(buf + 32, tag, tl < 24 ? tl : 24);
  std::memcpy(buf + 56, &idx, 4); hash_scalar(buf, sizeof(buf), out);
}

Point generator_h() {
  static const Point kH = []() {
    const char* label = "BASTION_ZK_H_GEN_V1";
    uint8_t h[64]{};
    bvm_sha512(reinterpret_cast<const uint8_t*>(label), std::strlen(label), h);
    for (uint32_t ctr = 0; ctr < 256u; ++ctr) {
      h[0] = static_cast<uint8_t>(h[0] ^ ctr);
      uint8_t enc[32]{}; std::memcpy(enc, h, 32); enc[31] &= 0x7fu;
      Point p;
      if (bvm_ed::pt_decode(p, enc)) {
        p = bvm_ed_int::pt_double(bvm_ed_int::pt_double(bvm_ed_int::pt_double(p)));
        if (!bvm_ed::fe_is_zero(p.x)) return p;
      }
    }
    return bvm_ed::pt_base();
  }();
  return kH;
}

struct HTable {
  Point win[64][8], top;
  explicit HTable(const Point& h) {
    Point cur = h;
    for (int i = 0; i < 64; ++i) {
      win[i][0] = cur;
      for (int j = 1; j < 8; ++j) win[i][j] = bvm_ed::pt_add(win[i][j - 1], cur);
      cur = bvm_ed_int::pt_double(bvm_ed_int::pt_double(bvm_ed_int::pt_double(bvm_ed_int::pt_double(cur))));
    }
    top = cur;
  }
};

Point pt_h_mul(const uint8_t s[32]) {
  static const HTable tbl(generator_h());
  Point r = bvm_ed::pt_zero();
  int carry = 0;
  for (int i = 0; i < 64; ++i) {
    int nib = static_cast<int>((s[i >> 1] >> ((i & 1) * 4)) & 0x0fu) + carry;
    carry = 0;
    if (nib > 8) { nib -= 16; carry = 1; }
    if (nib > 0) r = bvm_ed::pt_add(r, tbl.win[i][nib - 1]);
    else if (nib < 0) r = bvm_ed::pt_add(r, bvm_ed_int::pt_neg(tbl.win[i][-nib - 1]));
  }
  if (carry != 0) r = bvm_ed::pt_add(r, tbl.top);
  return r;
}

void fiat_shamir_or(const uint8_t* ctx, size_t ctx_len, uint8_t side, uint32_t bit,
                    const uint8_t c_enc[32], const uint8_t a0_enc[32], const uint8_t a1_enc[32],
                    uint8_t out_e[32]) {
  std::vector<uint8_t> buf;
  buf.reserve(ctx_len + 112u);
  static const char dom[] = "BVM_ZK_OR_V1";
  buf.insert(buf.end(), dom, dom + sizeof(dom) - 1u);
  buf.push_back(side); buf.push_back(static_cast<uint8_t>(bit));
  if (ctx_len > 0u && ctx != nullptr) buf.insert(buf.end(), ctx, ctx + ctx_len);
  buf.insert(buf.end(), c_enc, c_enc + 32);
  buf.insert(buf.end(), a0_enc, a0_enc + 32);
  buf.insert(buf.end(), a1_enc, a1_enc + 32);
  hash_scalar(buf.data(), buf.size(), out_e);
}

void prove_bit_or(uint32_t bit_val, uint8_t side, uint32_t bit, const uint8_t r_i[32],
                  const uint8_t seed[32], const uint8_t* ctx, size_t ctx_len,
                  uint8_t out_commit[32], uint8_t out_a[64], uint8_t out_sigma[128]) {
  uint8_t p2[32]{}, val_s[32]{}; sc_pow2(p2, bit);
  if (bit_val) std::memcpy(val_s, p2, 32);
  const Point G2 = bvm_ed_int::pt_base_mul(p2);
  const Point C = bvm_ed::pt_add(bvm_ed_int::pt_base_mul(val_s), pt_h_mul(r_i));
  bvm_ed::pt_encode(out_commit, C);
  uint8_t k[32]{}, e_sim[32]{}, s_sim[32]{}, a0_enc[32]{}, a1_enc[32]{};
  derive_scalar(seed, side ? "hk" : "lk", bit, k);
  derive_scalar(seed, side ? "he" : "le", bit, e_sim);
  derive_scalar(seed, side ? "hs" : "ls", bit, s_sim);
  if (bit_val == 0u) {
    bvm_ed::pt_encode(a0_enc, pt_h_mul(k));
    Point C1 = bvm_ed::pt_add(C, bvm_ed_int::pt_neg(G2));
    bvm_ed::pt_encode(a1_enc, bvm_ed::pt_add(pt_h_mul(s_sim), bvm_ed_int::pt_straus_neg_mul(e_sim, C1)));
    uint8_t e_all[32]{}, e0[32]{}, s0[32]{};
    fiat_shamir_or(ctx, ctx_len, side, bit, out_commit, a0_enc, a1_enc, e_all);
    sc_sub(e0, e_all, e_sim); bvm_ed_int::sc_muladd(s0, e0, r_i, k);
    std::memcpy(out_sigma, e0, 32); std::memcpy(out_sigma + 32, e_sim, 32);
    std::memcpy(out_sigma + 64, s0, 32); std::memcpy(out_sigma + 96, s_sim, 32);
  } else {
    bvm_ed::pt_encode(a0_enc, bvm_ed::pt_add(pt_h_mul(s_sim), bvm_ed_int::pt_straus_neg_mul(e_sim, C)));
    bvm_ed::pt_encode(a1_enc, pt_h_mul(k));
    uint8_t e_all[32]{}, e1[32]{}, s1[32]{};
    fiat_shamir_or(ctx, ctx_len, side, bit, out_commit, a0_enc, a1_enc, e_all);
    sc_sub(e1, e_all, e_sim); bvm_ed_int::sc_muladd(s1, e1, r_i, k);
    std::memcpy(out_sigma, e_sim, 32); std::memcpy(out_sigma + 32, e1, 32);
    std::memcpy(out_sigma + 64, s_sim, 32); std::memcpy(out_sigma + 96, s1, 32);
  }
  std::memcpy(out_a, a0_enc, 32); std::memcpy(out_a + 32, a1_enc, 32);
  bvm_secure_zero(k, 32);
}

struct MsmPair { uint8_t s[32]; Point p; };
Point pippenger_msm_4bit(const std::vector<MsmPair>& full_pts, const std::vector<MsmPair>& short64_pts) {
  Point acc = bvm_ed::pt_zero(), bkt[16]; uint8_t used[16];
  for (int win = 63; win >= 0; --win) {
    if (win != 63) for (int d = 0; d < 4; ++d) acc = bvm_ed_int::pt_double(acc);
    std::memset(used, 0, sizeof(used));
    const int bi = win >> 1, sh = (win & 1) * 4;
    for (const auto& it : full_pts) {
      const uint32_t k = (it.s[bi] >> sh) & 0x0fu;
      if (k) bkt[k] = used[k] ? bvm_ed::pt_add(bkt[k], it.p) : (used[k] = 1u, it.p);
    }
    if (win < 16) for (const auto& it : short64_pts) {
      const uint32_t k = (it.s[bi] >> sh) & 0x0fu;
      if (k) bkt[k] = used[k] ? bvm_ed::pt_add(bkt[k], it.p) : (used[k] = 1u, it.p);
    }
    Point run = bvm_ed::pt_zero(), wsum = bvm_ed::pt_zero(); bool any = false;
    for (int k = 15; k >= 1; --k) {
      if (used[k]) { run = any ? bvm_ed::pt_add(run, bkt[k]) : bkt[k]; any = true; }
      if (any) wsum = bvm_ed::pt_add(wsum, run);
    }
    if (any) acc = bvm_ed::pt_add(acc, wsum);
  }
  return acc;
}
}  // namespace

extern "C" {

BVM_API int32_t bvm_zk_commit(uint64_t value, const uint8_t blinding[32], bvm_zk_commitment_t* out_commit) {
  if (!blinding || !out_commit) return BVM_ERR_INVALID_ARG;
  uint8_t vs[32]{}, rb[32]{}, wide[64]{};
  sc_from_u64(vs, value); std::memcpy(wide, blinding, 32); bvm_ed_int::sc_reduce(rb, wide);
  bvm_ed::pt_encode(out_commit->point, bvm_ed::pt_add(bvm_ed_int::pt_base_mul(vs), pt_h_mul(rb)));
  return BVM_OK;
}

BVM_API int32_t bvm_zk_prove_range(uint64_t value, uint32_t max_limit, const uint8_t blinding[32],
    const uint8_t* context, size_t context_len, const uint8_t rng_seed[32], bvm_zk_range_proof_t* out_proof) {
  if (!blinding || !rng_seed || !out_proof || (context_len > 0u && !context)) return BVM_ERR_INVALID_ARG;
  if (value > static_cast<uint64_t>(max_limit)) return BVM_ERR_INVALID_ARG;
  std::memset(out_proof, 0, sizeof(*out_proof));
  out_proof->max_limit = max_limit;
  bvm_zk_commit(value, blinding, &out_proof->value_commit);
  uint8_t r_red[32]{}, wide[64]{}, sum_lo[32]{}, sum_hi[32]{};
  std::memcpy(wide, blinding, 32); bvm_ed_int::sc_reduce(r_red, wide);
  const uint64_t diff = static_cast<uint64_t>(max_limit) - value;
  for (uint32_t b = 0; b < BVM_ZK_BITS; ++b) {
    uint8_t rl[32]{}, rh[32]{};
    if (b + 1u < BVM_ZK_BITS) {
      derive_scalar(rng_seed, "rl", b, rl); sc_add(sum_lo, sum_lo, rl);
      derive_scalar(rng_seed, "rh", b, rh); sc_add(sum_hi, sum_hi, rh);
    } else {
      sc_sub(rl, r_red, sum_lo);
      uint8_t neg_r[32]{}; sc_neg(neg_r, r_red); sc_sub(rh, neg_r, sum_hi);
    }
    prove_bit_or(static_cast<uint32_t>((value >> b) & 1ULL), 0u, b, rl, rng_seed, context, context_len,
                 out_proof->bit_commits_lo[b], out_proof->a_lo[b], out_proof->sigma_lo[b]);
    prove_bit_or(static_cast<uint32_t>((diff >> b) & 1ULL), 1u, b, rh, rng_seed, context, context_len,
                 out_proof->bit_commits_hi[b], out_proof->a_hi[b], out_proof->sigma_hi[b]);
    bvm_secure_zero(rl, 32); bvm_secure_zero(rh, 32);
  }
  return BVM_OK;
}

BVM_API int32_t bvm_zk_verify_range(const bvm_zk_commitment_t* commit, uint32_t max_limit,
    const uint8_t* context, size_t context_len, const bvm_zk_range_proof_t* proof) {
  if (!commit || !proof || (context_len > 0u && !context)) return BVM_ERR_INVALID_ARG;
  if (proof->max_limit != max_limit || !bvm_ct_equal(commit->point, proof->value_commit.point, 32)) return BVM_ERR_AUTH_FAIL;
  Point C;
  if (!bvm_ed::pt_decode(C, commit->point)) return BVM_ERR_AUTH_FAIL;
  uint8_t wseed[32]{}, p_hash[32]{};
  bvm_sha256(reinterpret_cast<const uint8_t*>(proof), sizeof(*proof), p_hash);
  std::memcpy(wseed, p_hash, 32);
  uint8_t acc_h[32]{}, acc_g[32]{};
  Point sum_lo = bvm_ed::pt_zero(), sum_hi = bvm_ed::pt_zero();
  std::vector<MsmPair> full_pts, short_pts;
  full_pts.reserve(64); short_pts.reserve(128);
  for (uint32_t side = 0u; side < 2u; ++side) {
    for (uint32_t b = 0u; b < BVM_ZK_BITS; ++b) {
      const uint8_t* c_enc = side ? proof->bit_commits_hi[b] : proof->bit_commits_lo[b];
      const uint8_t* a_enc = side ? proof->a_hi[b] : proof->a_lo[b];
      const uint8_t* sig = side ? proof->sigma_hi[b] : proof->sigma_lo[b];
      const uint8_t *e0 = sig, *e1 = sig + 32, *s0 = sig + 64, *s1 = sig + 96;
      if (!bvm_ed_int::sc_is_canonical(e0) || !bvm_ed_int::sc_is_canonical(e1) ||
          !bvm_ed_int::sc_is_canonical(s0) || !bvm_ed_int::sc_is_canonical(s1)) return BVM_ERR_AUTH_FAIL;
      Point Cb, A0, A1;
      if (!bvm_ed::pt_decode(Cb, c_enc) || bvm_ed_int::is_small_order(Cb) ||
          !bvm_ed::pt_decode(A0, a_enc) || bvm_ed_int::is_small_order(A0) ||
          !bvm_ed::pt_decode(A1, a_enc + 32) || bvm_ed_int::is_small_order(A1)) return BVM_ERR_AUTH_FAIL;
      uint8_t e_all[32]{}, e_sum[32]{};
      fiat_shamir_or(context, context_len, static_cast<uint8_t>(side), b, c_enc, a_enc, a_enc + 32, e_all);
      sc_add(e_sum, e0, e1);
      if (!bvm_ct_equal(e_sum, e_all, 32)) return BVM_ERR_AUTH_FAIL;
      if (side == 0u) sum_lo = bvm_ed::pt_add(sum_lo, Cb);
      else sum_hi = bvm_ed::pt_add(sum_hi, Cb);
      uint8_t wt_raw[64]{}, wbuf[40]{}, alpha[32]{}, beta[32]{};
      std::memcpy(wbuf, wseed, 32); std::memcpy(wbuf + 32, &side, 4); std::memcpy(wbuf + 36, &b, 4);
      bvm_sha512(wbuf, sizeof(wbuf), wt_raw);
      std::memcpy(alpha, wt_raw, 8); std::memcpy(beta, wt_raw + 8, 8);
      alpha[0] |= 1u; beta[0] |= 1u;
      bvm_ed_int::sc_muladd(acc_h, alpha, s0, acc_h);
      bvm_ed_int::sc_muladd(acc_h, beta, s1, acc_h);
      uint8_t be1[32]{}, p2[32]{}; sc_mul(be1, beta, e1); sc_pow2(p2, b);
      bvm_ed_int::sc_muladd(acc_g, be1, p2, acc_g);
      uint8_t wc[32]{}; sc_mul(wc, alpha, e0); sc_add(wc, wc, be1);
      MsmPair mp{}; sc_neg(mp.s, wc); mp.p = Cb; full_pts.push_back(mp);
      MsmPair ma0{}; std::memcpy(ma0.s, alpha, 32); ma0.p = bvm_ed_int::pt_neg(A0); short_pts.push_back(ma0);
      MsmPair ma1{}; std::memcpy(ma1.s, beta, 32); ma1.p = bvm_ed_int::pt_neg(A1); short_pts.push_back(ma1);
    }
  }
  uint8_t sl_b[32]{}, c_b[32]{}, sh_b[32]{}, eh_b[32]{}, ms[32]{};
  bvm_ed::pt_encode(sl_b, sum_lo); bvm_ed::pt_encode(c_b, C);
  if (!bvm_ct_equal(sl_b, c_b, 32)) return BVM_ERR_AUTH_FAIL;
  sc_from_u64(ms, max_limit);
  bvm_ed::pt_encode(sh_b, sum_hi);
  bvm_ed::pt_encode(eh_b, bvm_ed::pt_add(bvm_ed_int::pt_base_mul(ms), bvm_ed_int::pt_neg(C)));
  if (!bvm_ct_equal(sh_b, eh_b, 32)) return BVM_ERR_AUTH_FAIL;
  const Point total = bvm_ed::pt_add(
      bvm_ed::pt_add(pt_h_mul(acc_h), bvm_ed_int::pt_base_mul(acc_g)),
      pippenger_msm_4bit(full_pts, short_pts));
  return (bvm_ed::fe_is_zero(total.x) && bvm_ed::fe_is_zero(bvm_ed::fe_sub(total.y, total.z)))
             ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

}  // extern "C"
