#include "bvm_zk_proof.h"
#include "bvm_crypto.h"
#include "crypto/frost_scalar.hpp"

#include <cstring>
#include <vector>

namespace {

using bvm_ed::Point;
using bvm_frost_sc::sc_add;
using bvm_frost_sc::sc_sub;
using bvm_frost_sc::sc_hash_seed;

void cds_challenge(const uint8_t* const* pks, uint32_t k,
                   const uint8_t* ctx, size_t ctx_len,
                   const std::vector<uint8_t>& r_encs, uint8_t out_c[32]) {
  std::vector<uint8_t> buf;
  static const char kDom[] = "BVM-ZK-SET-CDS-V1";
  buf.reserve(sizeof(kDom) + 4u + ctx_len + k * 64u);
  buf.insert(buf.end(), kDom, kDom + sizeof(kDom) - 1u);
  buf.insert(buf.end(), reinterpret_cast<const uint8_t*>(&k), reinterpret_cast<const uint8_t*>(&k) + 4);
  if (ctx_len > 0u && ctx != nullptr) buf.insert(buf.end(), ctx, ctx + ctx_len);
  for (uint32_t i = 0; i < k; ++i) buf.insert(buf.end(), pks[i], pks[i] + 32);
  buf.insert(buf.end(), r_encs.begin(), r_encs.end());
  uint8_t h[64]{};
  bvm_sha512(buf.data(), buf.size(), h);
  bvm_ed_int::sc_reduce(out_c, h);
  bvm_secure_zero(h, sizeof(h));
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_zk_prove_set_member(const uint8_t* const* set_pks, uint32_t set_size,
                                        uint32_t secret_idx, const uint8_t secret_scalar[32],
                                        const uint8_t* context, size_t context_len,
                                        const uint8_t rng_seed[32], bvm_zk_set_proof_t* out) {
  if (!set_pks || !secret_scalar || !rng_seed || !out || (context_len > 0u && !context) ||
      set_size == 0u || set_size > BVM_ZK_SET_MAX_K || secret_idx >= set_size) {
    return BVM_ERR_INVALID_ARG;
  }
  std::memset(out, 0, sizeof(*out));
  out->set_size = set_size;
  std::vector<uint8_t> r_encs(set_size * 32u);
  uint8_t k_real[32]{}, sum_e[32]{};
  for (uint32_t i = 0; i < set_size; ++i) {
    if (!set_pks[i]) return BVM_ERR_INVALID_ARG;
    if (i == secret_idx) {
      sc_hash_seed(rng_seed, "BVM-SET-K", i, k_real);
      bvm_ed::pt_encode(r_encs.data() + i * 32u, bvm_ed_int::pt_base_mul(k_real));
    } else {
      Point pi;
      if (!bvm_ed::pt_decode(pi, set_pks[i]) || bvm_ed_int::is_small_order(pi)) return BVM_ERR_INVALID_ARG;
      sc_hash_seed(rng_seed, "BVM-SET-E", i, out->e[i]);
      sc_hash_seed(rng_seed, "BVM-SET-S", i, out->s[i]);
      Point ri = bvm_ed::pt_add(bvm_ed_int::pt_base_mul(out->s[i]),
                                bvm_ed_int::pt_straus_neg_mul(out->e[i], pi));
      bvm_ed::pt_encode(r_encs.data() + i * 32u, ri);
      sc_add(sum_e, sum_e, out->e[i]);
    }
  }
  uint8_t c_all[32]{};
  cds_challenge(set_pks, set_size, context, context_len, r_encs, c_all);
  sc_sub(out->e[secret_idx], c_all, sum_e);
  bvm_ed_int::sc_muladd(out->s[secret_idx], out->e[secret_idx], secret_scalar, k_real);
  bvm_secure_zero(k_real, 32);
  return BVM_OK;
}

BVM_API int32_t bvm_zk_verify_set_member(const uint8_t* const* set_pks, uint32_t set_size,
                                         const uint8_t* context, size_t context_len,
                                         const bvm_zk_set_proof_t* proof) {
  if (!set_pks || !proof || (context_len > 0u && !context) ||
      set_size == 0u || set_size > BVM_ZK_SET_MAX_K || proof->set_size != set_size) {
    return BVM_ERR_INVALID_ARG;
  }
  std::vector<uint8_t> r_encs(set_size * 32u);
  uint8_t sum_e[32]{};
  for (uint32_t i = 0; i < set_size; ++i) {
    if (!set_pks[i]) return BVM_ERR_INVALID_ARG;
    if (!bvm_ed_int::sc_is_canonical(proof->e[i]) || !bvm_ed_int::sc_is_canonical(proof->s[i])) {
      return BVM_ERR_AUTH_FAIL;
    }
    Point pi;
    if (!bvm_ed::pt_decode(pi, set_pks[i]) || bvm_ed_int::is_small_order(pi)) return BVM_ERR_AUTH_FAIL;
    Point ri = bvm_ed::pt_add(bvm_ed_int::pt_base_mul(proof->s[i]),
                              bvm_ed_int::pt_straus_neg_mul(proof->e[i], pi));
    bvm_ed::pt_encode(r_encs.data() + i * 32u, ri);
    sc_add(sum_e, sum_e, proof->e[i]);
  }
  uint8_t c_all[32]{};
  cds_challenge(set_pks, set_size, context, context_len, r_encs, c_all);
  return bvm_ct_equal(sum_e, c_all, 32) ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

}  // extern "C"
