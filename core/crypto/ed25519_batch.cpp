#include "bvm_crypto.h"
#include "crypto/ed25519_internal.hpp"

#include <cstring>
#include <vector>

namespace {

using bvm_ed::Point;

struct BatchEntry {
  Point a;
  Point r;
  Point at[4];  // 0, A, 2A, 3A
  Point rt[4];  // 0, R, 2R, 3R
  uint8_t z[32]{};
  uint8_t zk[32]{};
};

void build_2bit_table(Point tbl[4], const Point& p) {
  tbl[0] = bvm_ed::pt_zero();
  tbl[1] = p;
  tbl[2] = bvm_ed_int::pt_double(p);
  tbl[3] = bvm_ed::pt_add(tbl[2], p);
}

void derive_batch_seed(const uint8_t* const* msgs, const size_t* msg_lens,
                       const uint8_t* const* pks, const uint8_t* const* sigs,
                       size_t count, uint8_t seed[32]) {
  std::vector<uint8_t> acc;
  acc.reserve(count * 96u + 32u);
  for (size_t i = 0; i < count; ++i) {
    acc.insert(acc.end(), pks[i], pks[i] + 32);
    acc.insert(acc.end(), sigs[i], sigs[i] + 64);
    uint8_t mh[32]{};
    bvm_sha256(msgs[i], msg_lens[i], mh);
    acc.insert(acc.end(), mh, mh + 32);
  }
  bvm_sha256(acc.data(), acc.size(), seed);
}

void derive_weight(const uint8_t seed[32], size_t idx, uint8_t z[32]) {
  uint8_t in[40]{};
  std::memcpy(in, seed, 32);
  uint64_t v = static_cast<uint64_t>(idx) + 1u;
  std::memcpy(in + 32, &v, 8);
  uint8_t h[32]{};
  bvm_sha256(in, sizeof(in), h);
  std::memset(z, 0, 32);
  std::memcpy(z, h, 16);  // 128-bit weight
  if (z[0] == 0) z[0] = 1;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_ed25519_verify_batch(const uint8_t* const* msgs,
                                         const size_t* msg_lens,
                                         const uint8_t* const* pks,
                                         const uint8_t* const* sigs,
                                         size_t count) {
  if (count == 0) return BVM_OK;
  if (msgs == nullptr || msg_lens == nullptr || pks == nullptr || sigs == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  if (count == 1) return bvm_ed25519_verify(msgs[0], msg_lens[0], pks[0], sigs[0]);

  for (size_t i = 0; i < count; ++i) {
    if (pks[i] == nullptr || sigs[i] == nullptr || (msg_lens[i] > 0 && msgs[i] == nullptr)) {
      return BVM_ERR_INVALID_ARG;
    }
    if (!bvm_ed_int::sc_is_canonical(sigs[i] + 32)) return BVM_ERR_AUTH_FAIL;
  }

  uint8_t seed[32]{};
  derive_batch_seed(msgs, msg_lens, pks, sigs, count, seed);

  std::vector<BatchEntry> entries(count);
  uint8_t z_s[32]{};
  const uint8_t zero[32]{};

  for (size_t i = 0; i < count; ++i) {
    BatchEntry& e = entries[i];
    if (!bvm_ed::pt_decode(e.a, pks[i]) || bvm_ed_int::is_small_order(e.a)) return BVM_ERR_AUTH_FAIL;
    if (!bvm_ed::pt_decode(e.r, sigs[i]) || bvm_ed_int::is_small_order(e.r)) return BVM_ERR_AUTH_FAIL;
    uint8_t k[32]{};
    bvm_ed_int::hash_k(k, sigs[i], pks[i], msgs[i], msg_lens[i]);
    derive_weight(seed, i, e.z);
    bvm_ed_int::sc_muladd(z_s, e.z, sigs[i] + 32, z_s);
    bvm_ed_int::sc_muladd(e.zk, e.z, k, zero);
    build_2bit_table(e.at, e.a);
    build_2bit_table(e.rt, e.r);
  }

  // Compute rhs = sum_i (z_i * R_i + zk_i * A_i) via simultaneous 2-bit multi-scalar mul.
  // z_i is 128 bits (64 2-bit digits); zk_i is 256 bits (128 2-bit digits).
  Point rhs = bvm_ed::pt_zero();
  for (int i = 127; i >= 0; --i) {
    if (i != 127) rhs = bvm_ed_int::pt_double(bvm_ed_int::pt_double(rhs));
    const int byte = i >> 2;
    const int shift = (i & 3) * 2;
    for (size_t j = 0; j < count; ++j) {
      uint8_t kn = (entries[j].zk[byte] >> shift) & 3u;
      if (kn != 0) rhs = bvm_ed::pt_add(rhs, entries[j].at[kn]);
      if (i < 64) {
        uint8_t rn = (entries[j].z[byte] >> shift) & 3u;
        if (rn != 0) rhs = bvm_ed::pt_add(rhs, entries[j].rt[rn]);
      }
    }
  }

  Point lhs = bvm_ed_int::pt_base_mul(z_s);
  uint8_t lb[32]{}, rb[32]{};
  bvm_ed::pt_encode(lb, lhs);
  bvm_ed::pt_encode(rb, rhs);
  return bvm_ct_equal(lb, rb, 32) ? BVM_OK : BVM_ERR_AUTH_FAIL;
}

}  // extern "C"
