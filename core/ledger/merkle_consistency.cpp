#include "bvm_wal.h"
#include "bvm_crypto.h"

#include <cstring>
#include <vector>

namespace {

inline uint64_t largest_pow2_lt(uint64_t n) {
  uint64_t k = 1;
  while ((k << 1) < n) k <<= 1;
  return k;
}

inline bool is_pow2(uint64_t n) { return n != 0 && (n & (n - 1u)) == 0; }

void mth_range(const uint8_t* leaves, uint64_t lo, uint64_t n, uint8_t out[32]) {
  if (n == 0) {
    bvm_sha256(nullptr, 0, out);
    return;
  }
  if (n == 1) {
    bvm_rfc6962_leaf_hash(leaves + lo * 32u, 32, out);
    return;
  }
  const uint64_t k = largest_pow2_lt(n);
  uint8_t left[32]{}, right[32]{};
  mth_range(leaves, lo, k, left);
  mth_range(leaves, lo + k, n - k, right);
  bvm_rfc6962_node_hash(left, right, out);
}

bool subproof(const uint8_t* leaves, uint64_t lo, uint64_t m, uint64_t n,
              bool b, bvm_rfc6962_proof_t* out) {
  if (m == n) {
    if (!b) {
      if (out->node_count >= BVM_RFC6962_MAX_PROOF) return false;
      mth_range(leaves, lo, m, out->nodes[out->node_count++]);
    }
    return true;
  }
  const uint64_t k = largest_pow2_lt(n);
  if (m <= k) {
    if (!subproof(leaves, lo, m, k, b, out)) return false;
    if (out->node_count >= BVM_RFC6962_MAX_PROOF) return false;
    mth_range(leaves, lo + k, n - k, out->nodes[out->node_count++]);
  } else {
    if (!subproof(leaves, lo + k, m - k, n - k, false, out)) return false;
    if (out->node_count >= BVM_RFC6962_MAX_PROOF) return false;
    mth_range(leaves, lo, k, out->nodes[out->node_count++]);
  }
  return true;
}

void bundle_sign_msg(const bvm_regulator_bundle_t* b, uint8_t msg[80]) {
  for (int i = 0; i < 8; ++i) {
    msg[i] = static_cast<uint8_t>((b->first_size >> (i * 8)) & 0xffu);
    msg[8 + i] = static_cast<uint8_t>((b->second_size >> (i * 8)) & 0xffu);
  }
  std::memcpy(msg + 16, b->first_root, 32);
  std::memcpy(msg + 48, b->second_root, 32);
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_rfc6962_leaf_hash(const uint8_t* data, size_t len, uint8_t out[32]) {
  if (out == nullptr || (len > 0 && data == nullptr)) return BVM_ERR_INVALID_ARG;
  if (len > (static_cast<size_t>(1) << 30)) return BVM_ERR_INVALID_ARG;
  if (len == 0) {
    const uint8_t empty_leaf[1] = {0x00u};
    return bvm_sha256(empty_leaf, 1u, out);
  }
  if (len <= 1024u) {
    uint8_t stack_buf[1025]{};
    stack_buf[0] = 0x00u;
    std::memcpy(stack_buf + 1, data, len);
    return bvm_sha256(stack_buf, len + 1u, out);
  }
  std::vector<uint8_t> buf;
  buf.reserve(len + 1u);
  buf.push_back(0x00u);
  buf.insert(buf.end(), data, data + len);
  return bvm_sha256(buf.data(), buf.size(), out);
}

BVM_API int32_t bvm_rfc6962_node_hash(const uint8_t left[32], const uint8_t right[32], uint8_t out[32]) {
  if (left == nullptr || right == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t buf[65]{};
  buf[0] = 0x01u;
  std::memcpy(buf + 1, left, 32);
  std::memcpy(buf + 33, right, 32);
  return bvm_sha256(buf, sizeof(buf), out);
}

BVM_API int32_t bvm_merkle_root_rfc6962(const uint8_t* leaves_32, uint64_t count, uint8_t out_root[32]) {
  if (out_root == nullptr || (count > 0 && leaves_32 == nullptr)) return BVM_ERR_INVALID_ARG;
  mth_range(leaves_32, 0, count, out_root);
  return BVM_OK;
}

BVM_API int32_t bvm_merkle_prove_consistency(const uint8_t* leaves_32,
                                             uint64_t first_size,
                                             uint64_t second_size,
                                             bvm_rfc6962_proof_t* out_proof) {
  if (leaves_32 == nullptr || out_proof == nullptr) return BVM_ERR_INVALID_ARG;
  if (first_size == 0 || first_size > second_size) return BVM_ERR_INVALID_ARG;
  std::memset(out_proof, 0, sizeof(*out_proof));
  out_proof->first_size = first_size;
  out_proof->second_size = second_size;
  if (first_size == second_size) return BVM_OK;
  if (!subproof(leaves_32, 0, first_size, second_size, true, out_proof)) {
    return BVM_ERR_BUFFER_TOO_SMALL;
  }
  return BVM_OK;
}

BVM_API int32_t bvm_merkle_verify_consistency(const uint8_t first_root[32],
                                              const uint8_t second_root[32],
                                              const bvm_rfc6962_proof_t* proof) {
  if (first_root == nullptr || second_root == nullptr || proof == nullptr) return BVM_ERR_INVALID_ARG;
  if (proof->node_count > BVM_RFC6962_MAX_PROOF) return BVM_ERR_INVALID_ARG;
  const uint64_t m = proof->first_size;
  const uint64_t n = proof->second_size;
  if (m == 0 || m > n) return BVM_ERR_TAMPERED;
  if (m == n) {
    return (proof->node_count == 0 && bvm_ct_equal(first_root, second_root, 32)) ? BVM_OK : BVM_ERR_TAMPERED;
  }
  if (proof->node_count == 0) return BVM_ERR_TAMPERED;

  std::vector<const uint8_t*> path;
  if (is_pow2(m)) path.push_back(first_root);
  for (uint32_t i = 0; i < proof->node_count; ++i) path.push_back(proof->nodes[i]);

  uint64_t fn = m - 1u;
  uint64_t sn = n - 1u;
  while ((fn & 1u) != 0) {
    fn >>= 1;
    sn >>= 1;
  }
  uint8_t fr[32]{}, sr[32]{};
  std::memcpy(fr, path[0], 32);
  std::memcpy(sr, path[0], 32);
  for (size_t i = 1; i < path.size(); ++i) {
    if (sn == 0) return BVM_ERR_TAMPERED;
    uint8_t tmp[32]{};
    if ((fn & 1u) != 0 || fn == sn) {
      bvm_rfc6962_node_hash(path[i], fr, tmp);
      std::memcpy(fr, tmp, 32);
      bvm_rfc6962_node_hash(path[i], sr, tmp);
      std::memcpy(sr, tmp, 32);
      while ((fn & 1u) == 0 && fn != 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      bvm_rfc6962_node_hash(sr, path[i], tmp);
      std::memcpy(sr, tmp, 32);
    }
    fn >>= 1;
    sn >>= 1;
  }
  if (sn != 0) return BVM_ERR_TAMPERED;
  if (!bvm_ct_equal(fr, first_root, 32)) return BVM_ERR_TAMPERED;
  if (!bvm_ct_equal(sr, second_root, 32)) return BVM_ERR_TAMPERED;
  return BVM_OK;
}

BVM_API int32_t bvm_wal_verify_bundle(const bvm_regulator_bundle_t* bundle,
                                      const uint8_t trusted_pk[32]) {
  if (bundle == nullptr || trusted_pk == nullptr) return BVM_ERR_INVALID_ARG;
  if (!bvm_ct_equal(bundle->signer_pk, trusted_pk, 32)) return BVM_ERR_AUTH_FAIL;
  uint8_t msg[80]{};
  bundle_sign_msg(bundle, msg);
  if (bvm_ed25519_verify(msg, sizeof(msg), trusted_pk, bundle->signature) != BVM_OK) {
    return BVM_ERR_AUTH_FAIL;
  }
  if (bundle->consistency.first_size != bundle->first_size ||
      bundle->consistency.second_size != bundle->second_size) {
    return BVM_ERR_TAMPERED;
  }
  return bvm_merkle_verify_consistency(bundle->first_root, bundle->second_root, &bundle->consistency);
}

}  // extern "C"
