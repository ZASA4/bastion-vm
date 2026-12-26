#include "bvm_zk_proof.h"
#include "bvm_crypto.h"
#include "crypto/ed25519_internal.hpp"

#include <cstring>
#include <vector>

namespace {

using bvm_ed::Point;

void sc_add(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
  uint8_t one[32]{}; one[0] = 1;
  bvm_ed_int::sc_muladd(out, a, one, b);
}

void sc_sub(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
  uint64_t bv[4]{}, res[4]{};
  for (int i = 0; i < 4; ++i) bv[i] = bvm_ed::load_le64(b + i * 8);
  __int128 borrow = 0;
  for (int i = 0; i < 4; ++i) {
    __int128 d = static_cast<__int128>(bvm_ed_int::SC_L[i]) - static_cast<__int128>(bv[i]) - borrow;
    if (d < 0) { d += (static_cast<__int128>(1) << 64); borrow = 1; } else { borrow = 0; }
    res[i] = static_cast<uint64_t>(d);
  }
  uint8_t neg_b[32]{}, wide[64]{};
  for (int i = 0; i < 4; ++i) std::memcpy(neg_b + i * 8, &res[i], 8);
  std::memcpy(wide, neg_b, 32);
  bvm_ed_int::sc_reduce(neg_b, wide);
  sc_add(out, a, neg_b);
}
void sc_from_u64(uint8_t out[32], uint64_t v) { std::memset(out, 0, 32); std::memcpy(out, &v, 8); }
void sc_pow2(uint8_t out[32], uint32_t bit) { std::memset(out, 0, 32); out[bit >> 3] = static_cast<uint8_t>(1u << (bit & 7u)); }
void hash_scalar(const uint8_t* d, size_t n, uint8_t out[32]) {
  uint8_t h[64]{}; bvm_sha512(d, n, h); bvm_ed_int::sc_reduce(out, h); bvm_secure_zero(h, sizeof(h));
}

void derive_scalar(const uint8_t seed[32], const char* tag, uint32_t idx, uint8_t out[32]) {
  uint8_t buf[64]{};
  std::memcpy(buf, seed, 32);
  const size_t tl = std::strlen(tag);
  std::memcpy(buf + 32, tag, tl < 24 ? tl : 24);
  std::memcpy(buf + 56, &idx, 4);
  hash_scalar(buf, sizeof(buf), out);
}

Point generator_h() {
  static const Point kH = []() {
    const char* label = "BASTION_ZK_H_GEN_V1";
    uint8_t h[64]{};
    bvm_sha512(reinterpret_cast<const uint8_t*>(label), std::strlen(label), h);
    for (uint32_t ctr = 0; ctr < 256u; ++ctr) {
      h[0] = static_cast<uint8_t>(h[0] ^ ctr);
      uint8_t enc[32]{};
      std::memcpy(enc, h, 32);
      enc[31] &= 0x7fu;
      Point p;
      if (bvm_ed::pt_decode(p, enc)) {
        // Clear cofactor 8 so H lies in the prime-order subgroup
        p = bvm_ed_int::pt_double(bvm_ed_int::pt_double(bvm_ed_int::pt_double(p)));
        if (!bvm_ed::fe_is_zero(p.x)) return p;
      }
    }
    return bvm_ed::pt_base();
  }();
  return kH;
}

struct HTable {
  Point win[64][8];
  Point top;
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

Point pedersen_commit_pt(uint64_t value, const uint8_t blinding[32]) {
  uint8_t vs[32]{}, rb[32]{}, wide[64]{};
  sc_from_u64(vs, value);
  std::memcpy(wide, blinding, 32);
  bvm_ed_int::sc_reduce(rb, wide);
  return bvm_ed::pt_add(bvm_ed_int::pt_base_mul(vs), pt_h_mul(rb));
}

void fiat_shamir_or(const uint8_t* ctx, size_t ctx_len, uint8_t side, uint32_t bit,
                    const uint8_t c_enc[32], const uint8_t a0_enc[32], const uint8_t a1_enc[32],
                    uint8_t out_e[32]) {
  std::vector<uint8_t> buf;
  buf.reserve(ctx_len + 104u);
  static const char dom[] = "BVM_ZK_OR_V1";
  buf.insert(buf.end(), dom, dom + sizeof(dom) - 1u);
  buf.push_back(side);
  buf.push_back(static_cast<uint8_t>(bit));
  if (ctx_len > 0 && ctx != nullptr) buf.insert(buf.end(), ctx, ctx + ctx_len);
  buf.insert(buf.end(), c_enc, c_enc + 32);
  buf.insert(buf.end(), a0_enc, a0_enc + 32);
  buf.insert(buf.end(), a1_enc, a1_enc + 32);
  hash_scalar(buf.data(), buf.size(), out_e);
}

void prove_bit_or(uint32_t bit_val, uint8_t side, uint32_t bit, const uint8_t r_i[32],
                  const uint8_t seed[32], const uint8_t* ctx, size_t ctx_len,
                  uint8_t out_commit[32], uint8_t out_sigma[128]) {
  // C_i = (bit_val * 2^bit)*G + r_i*H
  uint8_t p2[32]{}, val_s[32]{};
  sc_pow2(p2, bit);
  if (bit_val) std::memcpy(val_s, p2, 32);
  const Point G2 = bvm_ed_int::pt_base_mul(p2);
  const Point C = bvm_ed::pt_add(bvm_ed_int::pt_base_mul(val_s), pt_h_mul(r_i));
  bvm_ed::pt_encode(out_commit, C);
  uint8_t k[32]{}, e_sim[32]{}, s_sim[32]{};
  derive_scalar(seed, side ? "hk" : "lk", bit, k);
  derive_scalar(seed, side ? "he" : "le", bit, e_sim);
  derive_scalar(seed, side ? "hs" : "ls", bit, s_sim);
  uint8_t a0_enc[32]{}, a1_enc[32]{};
  if (bit_val == 0u) {
    bvm_ed::pt_encode(a0_enc, pt_h_mul(k));
    Point C1 = bvm_ed::pt_add(C, bvm_ed_int::pt_neg(G2));
    Point A1 = bvm_ed::pt_add(pt_h_mul(s_sim), bvm_ed_int::pt_straus_neg_mul(e_sim, C1));
    bvm_ed::pt_encode(a1_enc, A1);
    uint8_t e_all[32]{}, e0[32]{}, s0[32]{};
    fiat_shamir_or(ctx, ctx_len, side, bit, out_commit, a0_enc, a1_enc, e_all);
    sc_sub(e0, e_all, e_sim);
    bvm_ed_int::sc_muladd(s0, e0, r_i, k);
    std::memcpy(out_sigma + 0, e0, 32); std::memcpy(out_sigma + 32, e_sim, 32);
    std::memcpy(out_sigma + 64, s0, 32); std::memcpy(out_sigma + 96, s_sim, 32);
  } else {
    Point A0 = bvm_ed::pt_add(pt_h_mul(s_sim), bvm_ed_int::pt_straus_neg_mul(e_sim, C));
    bvm_ed::pt_encode(a0_enc, A0);
    bvm_ed::pt_encode(a1_enc, pt_h_mul(k));
    uint8_t e_all[32]{}, e1[32]{}, s1[32]{};
    fiat_shamir_or(ctx, ctx_len, side, bit, out_commit, a0_enc, a1_enc, e_all);
    sc_sub(e1, e_all, e_sim);
    bvm_ed_int::sc_muladd(s1, e1, r_i, k);
    std::memcpy(out_sigma + 0, e_sim, 32); std::memcpy(out_sigma + 32, e1, 32);
    std::memcpy(out_sigma + 64, s_sim, 32); std::memcpy(out_sigma + 96, s1, 32);
  }
  bvm_secure_zero(k, 32);
}

bool verify_bit_or(uint8_t side, uint32_t bit, const uint8_t c_enc[32],
                   const uint8_t sigma[128], const uint8_t* ctx, size_t ctx_len) {
  const uint8_t* e0 = sigma, *e1 = sigma + 32, *s0 = sigma + 64, *s1 = sigma + 96;
  if (!bvm_ed_int::sc_is_canonical(e0) || !bvm_ed_int::sc_is_canonical(e1) ||
      !bvm_ed_int::sc_is_canonical(s0) || !bvm_ed_int::sc_is_canonical(s1)) return false;
  Point C;
  if (!bvm_ed::pt_decode(C, c_enc) || bvm_ed_int::is_small_order(C)) return false;
  uint8_t p2[32]{}; sc_pow2(p2, bit);
  const Point C1 = bvm_ed::pt_add(C, bvm_ed_int::pt_neg(bvm_ed_int::pt_base_mul(p2)));
  const Point A0 = bvm_ed::pt_add(pt_h_mul(s0), bvm_ed_int::pt_straus_neg_mul(e0, C));
  const Point A1 = bvm_ed::pt_add(pt_h_mul(s1), bvm_ed_int::pt_straus_neg_mul(e1, C1));
  uint8_t a0_enc[32]{}, a1_enc[32]{}, e_all[32]{}, e_sum[32]{};
  bvm_ed::pt_encode(a0_enc, A0);
  bvm_ed::pt_encode(a1_enc, A1);
  fiat_shamir_or(ctx, ctx_len, side, bit, c_enc, a0_enc, a1_enc, e_all);
  sc_add(e_sum, e0, e1);
  return bvm_ct_equal(e_sum, e_all, 32) == 1;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_zk_commit(uint64_t value, const uint8_t blinding[32], bvm_zk_commitment_t* out_commit) {
  if (!blinding || !out_commit) return BVM_ERR_INVALID_ARG;
  Point c = pedersen_commit_pt(value, blinding);
  bvm_ed::pt_encode(out_commit->point, c);
  return BVM_OK;
}

BVM_API int32_t bvm_zk_prove_range(uint64_t value, uint32_t max_limit, const uint8_t blinding[32],
    const uint8_t* context, size_t context_len, const uint8_t rng_seed[32], bvm_zk_range_proof_t* out_proof) {
  if (!blinding || !rng_seed || !out_proof || (context_len > 0 && !context)) return BVM_ERR_INVALID_ARG;
  if (value > static_cast<uint64_t>(max_limit)) return BVM_ERR_INVALID_ARG;
  std::memset(out_proof, 0, sizeof(*out_proof));
  out_proof->max_limit = max_limit;
  bvm_zk_commit(value, blinding, &out_proof->value_commit);
  uint8_t r_red[32]{}, wide[64]{};
  std::memcpy(wide, blinding, 32); bvm_ed_int::sc_reduce(r_red, wide);
  uint8_t sum_lo[32]{}, sum_hi[32]{};
  uint64_t diff = static_cast<uint64_t>(max_limit) - value;
  for (uint32_t b = 0; b < BVM_ZK_BITS; ++b) {
    uint8_t rl[32]{}, rh[32]{};
    if (b + 1 < BVM_ZK_BITS) {
      derive_scalar(rng_seed, "rl", b, rl); sc_add(sum_lo, sum_lo, rl);
      derive_scalar(rng_seed, "rh", b, rh); sc_add(sum_hi, sum_hi, rh);
    } else {
      sc_sub(rl, r_red, sum_lo);
      uint8_t neg_r[32]{}, zero[32]{};
      sc_sub(neg_r, zero, r_red);
      sc_sub(rh, neg_r, sum_hi);
    }
    prove_bit_or(static_cast<uint32_t>((value >> b) & 1ULL), 0u, b, rl, rng_seed,
                 context, context_len, out_proof->bit_commits_lo[b], out_proof->sigma_lo[b]);
    prove_bit_or(static_cast<uint32_t>((diff >> b) & 1ULL), 1u, b, rh, rng_seed,
                 context, context_len, out_proof->bit_commits_hi[b], out_proof->sigma_hi[b]);
    bvm_secure_zero(rl, 32); bvm_secure_zero(rh, 32);
  }
  return BVM_OK;
}

BVM_API int32_t bvm_zk_verify_range(const bvm_zk_commitment_t* commit, uint32_t max_limit,
    const uint8_t* context, size_t context_len, const bvm_zk_range_proof_t* proof) {
  if (!commit || !proof || (context_len > 0 && !context)) return BVM_ERR_INVALID_ARG;
  if (proof->max_limit != max_limit || !bvm_ct_equal(commit->point, proof->value_commit.point, 32)) return BVM_ERR_AUTH_FAIL;
  Point C;
  if (!bvm_ed::pt_decode(C, commit->point)) return BVM_ERR_AUTH_FAIL;
  Point sum_lo = bvm_ed::pt_zero(), sum_hi = bvm_ed::pt_zero();
  for (uint32_t b = 0; b < BVM_ZK_BITS; ++b) {
    if (!verify_bit_or(0u, b, proof->bit_commits_lo[b], proof->sigma_lo[b], context, context_len)) return BVM_ERR_AUTH_FAIL;
    if (!verify_bit_or(1u, b, proof->bit_commits_hi[b], proof->sigma_hi[b], context, context_len)) return BVM_ERR_AUTH_FAIL;
    Point pl, ph;
    if (!bvm_ed::pt_decode(pl, proof->bit_commits_lo[b]) || !bvm_ed::pt_decode(ph, proof->bit_commits_hi[b])) return BVM_ERR_AUTH_FAIL;
    sum_lo = bvm_ed::pt_add(sum_lo, pl);
    sum_hi = bvm_ed::pt_add(sum_hi, ph);
  }
  uint8_t sl_b[32]{}, c_b[32]{};
  bvm_ed::pt_encode(sl_b, sum_lo);
  bvm_ed::pt_encode(c_b, C);
  if (!bvm_ct_equal(sl_b, c_b, 32)) return BVM_ERR_AUTH_FAIL;
  uint8_t ms[32]{}; sc_from_u64(ms, max_limit);
  Point expected_hi = bvm_ed::pt_add(bvm_ed_int::pt_base_mul(ms), bvm_ed_int::pt_neg(C));
  uint8_t sh_b[32]{}, eh_b[32]{};
  bvm_ed::pt_encode(sh_b, sum_hi);
  bvm_ed::pt_encode(eh_b, expected_hi);
  return bvm_ct_equal(sh_b, eh_b, 32) ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

}  // extern "C"
