#include "bvm_ledger.h"
#include "bvm_crypto.h"

#include <array>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

struct LedgerRecord {
  uint64_t seq = 0;
  uint64_t timestamp = 0;
  uint8_t verdict = 0;
  std::string tenant;
  std::string tool;
  uint8_t verdict_leaf[32]{};
  uint8_t secret_leaf[32]{};
  uint8_t prev_hash[32]{};
  uint8_t chain_hash[32]{};
};

struct bvm_ledger {
  mutable std::mutex mu;
  uint8_t sk[64]{};
  uint8_t pk[32]{};
  std::vector<LedgerRecord> records;
};

namespace {

void put_u64(std::vector<uint8_t>& b, uint64_t v) {
  for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xffu));
}

void hash_pair(const uint8_t left[32], const uint8_t right[32], uint8_t out[32]) {
  uint8_t buf[65]{};
  buf[0] = 0x01;  // domain separator for internal Merkle nodes
  std::memcpy(buf + 1, left, 32);
  std::memcpy(buf + 33, right, 32);
  bvm_sha256(buf, sizeof(buf), out);
}

void compute_verdict_leaf(uint64_t seq, uint64_t ts, uint8_t verdict,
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

void compute_chain_hash(const LedgerRecord& r, uint8_t out[32]) {
  uint8_t buf[96]{};
  std::memcpy(buf, r.prev_hash, 32);
  std::memcpy(buf + 32, r.verdict_leaf, 32);
  std::memcpy(buf + 64, r.secret_leaf, 32);
  bvm_sha256(buf, sizeof(buf), out);
}

void collect_leaves(const bvm_ledger_t* l, std::vector<std::array<uint8_t, 32>>& leaves) {
  leaves.clear();
  leaves.reserve(l->records.size() * 2);
  for (const auto& r : l->records) {
    std::array<uint8_t, 32> a{}, b{};
    std::memcpy(a.data(), r.verdict_leaf, 32);
    std::memcpy(b.data(), r.secret_leaf, 32);
    leaves.push_back(a);
    leaves.push_back(b);
  }
}

void compute_merkle_root(const std::vector<std::array<uint8_t, 32>>& leaves, uint8_t root[32]) {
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

void build_receipt_msg(const bvm_ledger_receipt_t* r, uint8_t msg[72]) {
  for (int i = 0; i < 8; ++i) msg[i] = static_cast<uint8_t>((r->entry_count >> (i * 8)) & 0xffu);
  std::memcpy(msg + 8, r->merkle_root, 32);
  std::memcpy(msg + 40, r->head_chain_hash, 32);
}

void fill_receipt_locked(const bvm_ledger_t* l, bvm_ledger_receipt_t* out) {
  std::memset(out, 0, sizeof(*out));
  out->entry_count = l->records.size();
  std::vector<std::array<uint8_t, 32>> leaves;
  collect_leaves(l, leaves);
  compute_merkle_root(leaves, out->merkle_root);
  if (!l->records.empty()) std::memcpy(out->head_chain_hash, l->records.back().chain_hash, 32);
  std::memcpy(out->signer_pk, l->pk, 32);
  uint8_t msg[72]{};
  build_receipt_msg(out, msg);
  bvm_ed25519_sign(msg, sizeof(msg), l->sk, out->signature);
}

}  // namespace

extern "C" {

BVM_API bvm_ledger_t* bvm_ledger_create(const uint8_t signer_sk[64]) {
  if (signer_sk == nullptr) return nullptr;
  auto* l = new bvm_ledger();
  std::memcpy(l->sk, signer_sk, 64);
  std::memcpy(l->pk, signer_sk + 32, 32);
  return l;
}

BVM_API void bvm_ledger_destroy(bvm_ledger_t* ledger) {
  if (ledger == nullptr) return;
  bvm_secure_zero(ledger->sk, sizeof(ledger->sk));
  delete ledger;
}

BVM_API int32_t bvm_ledger_append(bvm_ledger_t* ledger,
                                  uint64_t timestamp,
                                  uint8_t verdict,
                                  const char* tenant,
                                  const char* tool,
                                  const uint8_t* confidential_data,
                                  size_t confidential_len,
                                  bvm_ledger_receipt_t* out_receipt) {
  if (ledger == nullptr || tenant == nullptr || tool == nullptr) return BVM_ERR_INVALID_ARG;
  if (confidential_len > 0 && confidential_data == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(ledger->mu);
  LedgerRecord rec;
  rec.seq = ledger->records.size();
  rec.timestamp = timestamp;
  rec.verdict = verdict;
  rec.tenant = tenant;
  rec.tool = tool;
  if (!ledger->records.empty()) {
    std::memcpy(rec.prev_hash, ledger->records.back().chain_hash, 32);
  }
  compute_verdict_leaf(rec.seq, rec.timestamp, rec.verdict, rec.tenant, rec.tool, rec.verdict_leaf);
  uint8_t salt[16]{};
  bvm_random_bytes(salt, sizeof(salt));
  std::vector<uint8_t> sbuf;
  sbuf.push_back(0x00); sbuf.push_back('S');
  sbuf.insert(sbuf.end(), salt, salt + 16);
  if (confidential_len > 0) sbuf.insert(sbuf.end(), confidential_data, confidential_data + confidential_len);
  bvm_sha256(sbuf.data(), sbuf.size(), rec.secret_leaf);
  bvm_secure_zero(salt, sizeof(salt));
  compute_chain_hash(rec, rec.chain_hash);
  ledger->records.push_back(std::move(rec));
  if (out_receipt != nullptr) fill_receipt_locked(ledger, out_receipt);
  return BVM_OK;
}

BVM_API uint64_t bvm_ledger_count(const bvm_ledger_t* ledger) {
  if (ledger == nullptr) return 0;
  std::lock_guard<std::mutex> lk(ledger->mu);
  return ledger->records.size();
}

BVM_API int32_t bvm_ledger_get_entry(const bvm_ledger_t* ledger,
                                     uint64_t idx,
                                     bvm_ledger_entry_info_t* out_info) {
  if (ledger == nullptr || out_info == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(ledger->mu);
  if (idx >= ledger->records.size()) return BVM_ERR_NOT_FOUND;
  const auto& r = ledger->records[idx];
  std::memset(out_info, 0, sizeof(*out_info));
  out_info->seq = r.seq;
  out_info->timestamp = r.timestamp;
  out_info->verdict = r.verdict;
  const size_t tn = r.tenant.size() < 31 ? r.tenant.size() : 31;
  const size_t tl = r.tool.size() < 31 ? r.tool.size() : 31;
  if (tn > 0) std::memcpy(out_info->tenant, r.tenant.data(), tn);
  if (tl > 0) std::memcpy(out_info->tool, r.tool.data(), tl);
  std::memcpy(out_info->chain_hash, r.chain_hash, 32);
  return BVM_OK;
}

BVM_API int32_t bvm_ledger_get_receipt(const bvm_ledger_t* ledger,
                                       bvm_ledger_receipt_t* out_receipt) {
  if (ledger == nullptr || out_receipt == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(ledger->mu);
  fill_receipt_locked(ledger, out_receipt);
  return BVM_OK;
}

BVM_API int32_t bvm_ledger_prove_verdict(const bvm_ledger_t* ledger,
                                         uint64_t entry_idx,
                                         bvm_merkle_proof_t* out_proof) {
  if (ledger == nullptr || out_proof == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(ledger->mu);
  if (entry_idx >= ledger->records.size()) return BVM_ERR_NOT_FOUND;
  std::memset(out_proof, 0, sizeof(*out_proof));
  std::vector<std::array<uint8_t, 32>> level;
  collect_leaves(ledger, level);
  uint32_t idx = static_cast<uint32_t>(entry_idx * 2);
  out_proof->leaf_index = idx;
  std::memcpy(out_proof->leaf_hash, level[idx].data(), 32);
  while (level.size() > 1 && out_proof->depth < BVM_MERKLE_MAX_DEPTH) {
    if (level.size() % 2 == 1) level.push_back(level.back());
    const uint32_t sib = (idx % 2 == 0) ? (idx + 1) : (idx - 1);
    std::memcpy(out_proof->siblings[out_proof->depth], level[sib].data(), 32);
    out_proof->is_right[out_proof->depth] = (idx % 2 == 0) ? 1u : 0u;
    ++out_proof->depth;
    std::vector<std::array<uint8_t, 32>> next(level.size() / 2);
    for (size_t i = 0; i < next.size(); ++i) {
      hash_pair(level[i * 2].data(), level[i * 2 + 1].data(), next[i].data());
    }
    level = std::move(next);
    idx /= 2;
  }
  return BVM_OK;
}

BVM_API int32_t bvm_ledger_verify_proof(const bvm_merkle_proof_t* proof,
                                        const uint8_t expected_root[32]) {
  if (proof == nullptr || expected_root == nullptr || proof->depth > BVM_MERKLE_MAX_DEPTH) {
    return BVM_ERR_INVALID_ARG;
  }
  uint8_t cur[32]{};
  std::memcpy(cur, proof->leaf_hash, 32);
  for (uint32_t d = 0; d < proof->depth; ++d) {
    uint8_t next[32]{};
    if (proof->is_right[d]) hash_pair(cur, proof->siblings[d], next);
    else hash_pair(proof->siblings[d], cur, next);
    std::memcpy(cur, next, 32);
  }
  return bvm_ct_equal(cur, expected_root, 32) ? BVM_OK : BVM_ERR_TAMPERED;
}

BVM_API int32_t bvm_ledger_verify_receipt(const bvm_ledger_receipt_t* receipt,
                                          const uint8_t trusted_pk[32]) {
  if (receipt == nullptr || trusted_pk == nullptr) return BVM_ERR_INVALID_ARG;
  if (!bvm_ct_equal(receipt->signer_pk, trusted_pk, 32)) return BVM_ERR_AUTH_FAIL;
  uint8_t msg[72]{};
  build_receipt_msg(receipt, msg);
  return bvm_ed25519_verify(msg, sizeof(msg), trusted_pk, receipt->signature);
}

BVM_API int32_t bvm_ledger_verify_all(const bvm_ledger_t* ledger,
                                      const uint8_t trusted_pk[32]) {
  if (ledger == nullptr || trusted_pk == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(ledger->mu);
  uint8_t prev[32]{};
  for (size_t i = 0; i < ledger->records.size(); ++i) {
    const auto& r = ledger->records[i];
    if (r.seq != i || !bvm_ct_equal(r.prev_hash, prev, 32)) return BVM_ERR_TAMPERED;
    uint8_t vl[32]{}, ch[32]{};
    compute_verdict_leaf(r.seq, r.timestamp, r.verdict, r.tenant, r.tool, vl);
    if (!bvm_ct_equal(vl, r.verdict_leaf, 32)) return BVM_ERR_TAMPERED;
    compute_chain_hash(r, ch);
    if (!bvm_ct_equal(ch, r.chain_hash, 32)) return BVM_ERR_TAMPERED;
    std::memcpy(prev, r.chain_hash, 32);
  }
  bvm_ledger_receipt_t rec{};
  fill_receipt_locked(ledger, &rec);
  return bvm_ledger_verify_receipt(&rec, trusted_pk);
}

}  // extern "C"
