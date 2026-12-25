#ifndef BVM_MERKLE_UTIL_HPP
#define BVM_MERKLE_UTIL_HPP

#include "bvm_crypto.h"

#include <array>
#include <cstring>
#include <string>
#include <vector>

namespace bvm_merkle {

inline void put_u64(std::vector<uint8_t>& b, uint64_t v) {
  for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xffu));
}

inline void hash_pair(const uint8_t left[32], const uint8_t right[32], uint8_t out[32]) {
  uint8_t buf[65]{};
  buf[0] = 0x01;
  std::memcpy(buf + 1, left, 32);
  std::memcpy(buf + 33, right, 32);
  bvm_sha256(buf, sizeof(buf), out);
}

inline void compute_verdict_leaf(uint64_t seq, uint64_t ts, uint8_t verdict,
                                 const std::string& tenant, const std::string& tool,
                                 uint8_t out[32]) {
  std::vector<uint8_t> b;
  b.push_back(0x00);
  b.push_back('V');
  put_u64(b, seq);
  put_u64(b, ts);
  b.push_back(verdict);
  b.insert(b.end(), tenant.begin(), tenant.end());
  b.push_back('|');
  b.insert(b.end(), tool.begin(), tool.end());
  bvm_sha256(b.data(), b.size(), out);
}

inline void compute_merkle_root(const std::vector<std::array<uint8_t, 32>>& leaves,
                                uint8_t root[32]) {
  if (leaves.empty()) {
    std::memset(root, 0, 32);
    return;
  }
  auto level = leaves;
  while (level.size() > 1) {
    if (level.size() % 2 == 1) level.push_back(level.back());
    std::vector<std::array<uint8_t, 32>> next(level.size() / 2);
    for (size_t i = 0; i < next.size(); ++i) {
      hash_pair(level[i * 2].data(), level[i * 2 + 1].data(), next[i].data());
    }
    level = std::move(next);
  }
  std::memcpy(root, level[0].data(), 32);
}

}  // namespace bvm_merkle

#endif
