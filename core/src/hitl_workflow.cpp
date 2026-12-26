#include "bvm_hitl.h"
#include "bvm_crypto.h"

#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct Approver {
  uint8_t ed_pk[32]{};
  bool has_pq = false;
  std::vector<uint8_t> pq_pk;
};

struct HitlItem {
  uint64_t action_id = 0;
  uint8_t hash[32]{};
  uint64_t expires_at_s = 0;
  uint8_t state = BVM_HITL_PENDING;
  std::unordered_set<std::string> approved_by;
};

struct bvm_hitl_queue {
  mutable std::mutex mu;
  uint32_t threshold_m = 1;
  std::unordered_map<std::string, Approver> approvers;
  std::unordered_map<uint64_t, HitlItem> items;
};

extern "C" {

BVM_API bvm_hitl_queue_t* bvm_hitl_create(uint32_t threshold_m) {
  auto* q = new bvm_hitl_queue();
  q->threshold_m = threshold_m > 0 ? threshold_m : 1u;
  return q;
}

BVM_API void bvm_hitl_destroy(bvm_hitl_queue_t* q) { delete q; }

BVM_API int32_t bvm_hitl_add_approver(bvm_hitl_queue_t* q, const char* approver_id,
                                      const uint8_t ed_pk[32],
                                      const uint8_t pq_pk[BVM_MLDSA65_PK_BYTES]) {
  if (!q || !approver_id || approver_id[0] == '\0' || !ed_pk) return BVM_ERR_INVALID_ARG;
  Approver a{};
  std::memcpy(a.ed_pk, ed_pk, 32);
  if (pq_pk) {
    a.has_pq = true;
    a.pq_pk.assign(pq_pk, pq_pk + BVM_MLDSA65_PK_BYTES);
  }
  std::lock_guard<std::mutex> lk(q->mu);
  q->approvers[approver_id] = std::move(a);
  return BVM_OK;
}

BVM_API int32_t bvm_hitl_submit(bvm_hitl_queue_t* q, uint64_t action_id,
                                const uint8_t action_hash[32],
                                uint64_t expires_at_s) {
  if (!q || !action_hash) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(q->mu);
  if (q->items.count(action_id) > 0) return BVM_ERR_REPLAY_CONFLICT;
  HitlItem it;
  it.action_id = action_id;
  std::memcpy(it.hash, action_hash, 32);
  it.expires_at_s = expires_at_s;
  it.state = BVM_HITL_PENDING;
  q->items.emplace(action_id, std::move(it));
  return BVM_OK;
}

BVM_API int32_t bvm_hitl_approve(bvm_hitl_queue_t* q, uint64_t action_id,
                                 const char* approver_id,
                                 const uint8_t ed_sig[64],
                                 const uint8_t pq_sig[BVM_MLDSA65_SIG_BYTES],
                                 uint64_t now_s) {
  if (!q || !approver_id || !ed_sig) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(q->mu);
  auto ait = q->approvers.find(approver_id);
  if (ait == q->approvers.end()) return BVM_ERR_AUTH_FAIL;
  auto iit = q->items.find(action_id);
  if (iit == q->items.end()) return BVM_ERR_NOT_FOUND;
  HitlItem& item = iit->second;
  if (item.state == BVM_HITL_EXECUTED) return BVM_ERR_REPLAY_CONFLICT;
  if (item.state == BVM_HITL_REJECTED) return BVM_ERR_POLICY_DENY;
  if (item.expires_at_s > 0 && now_s > item.expires_at_s) {
    item.state = BVM_HITL_EXPIRED;
    return BVM_ERR_TIMEOUT;
  }
  if (item.approved_by.count(approver_id) > 0) return BVM_ERR_REPLAY_CONFLICT;
  if (bvm_ed25519_verify(item.hash, 32, ait->second.ed_pk, ed_sig) != BVM_OK) {
    return BVM_ERR_AUTH_FAIL;
  }
  if (ait->second.has_pq) {
    if (!pq_sig) return BVM_ERR_AUTH_FAIL;
    if (bvm_mldsa65_verify(item.hash, 32, ait->second.pq_pk.data(), pq_sig) != BVM_OK) {
      return BVM_ERR_AUTH_FAIL;
    }
  }
  item.approved_by.insert(approver_id);
  if (item.approved_by.size() >= q->threshold_m) item.state = BVM_HITL_APPROVED;
  return BVM_OK;
}

BVM_API int32_t bvm_hitl_reject(bvm_hitl_queue_t* q, uint64_t action_id, const char* approver_id) {
  if (!q || !approver_id) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(q->mu);
  if (q->approvers.count(approver_id) == 0) return BVM_ERR_AUTH_FAIL;
  auto it = q->items.find(action_id);
  if (it == q->items.end()) return BVM_ERR_NOT_FOUND;
  if (it->second.state == BVM_HITL_EXECUTED) return BVM_ERR_REPLAY_CONFLICT;
  it->second.state = BVM_HITL_REJECTED;
  return BVM_OK;
}

BVM_API int32_t bvm_hitl_consume(bvm_hitl_queue_t* q, uint64_t action_id, uint64_t now_s) {
  if (!q) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(q->mu);
  auto it = q->items.find(action_id);
  if (it == q->items.end()) return BVM_ERR_NOT_FOUND;
  HitlItem& item = it->second;
  if (item.state == BVM_HITL_EXECUTED) return BVM_ERR_REPLAY_CONFLICT;
  if (item.expires_at_s > 0 && now_s > item.expires_at_s) {
    item.state = BVM_HITL_EXPIRED;
    return BVM_ERR_TIMEOUT;
  }
  if (item.state != BVM_HITL_APPROVED) return BVM_ERR_QUORUM_FAIL;
  item.state = BVM_HITL_EXECUTED;
  return BVM_OK;
}

BVM_API uint8_t bvm_hitl_state(const bvm_hitl_queue_t* q, uint64_t action_id) {
  if (!q) return BVM_HITL_REJECTED;
  std::lock_guard<std::mutex> lk(q->mu);
  auto it = q->items.find(action_id);
  return it == q->items.end() ? BVM_HITL_REJECTED : it->second.state;
}

BVM_API uint32_t bvm_hitl_approval_count(const bvm_hitl_queue_t* q, uint64_t action_id) {
  if (!q) return 0u;
  std::lock_guard<std::mutex> lk(q->mu);
  auto it = q->items.find(action_id);
  return it == q->items.end() ? 0u : static_cast<uint32_t>(it->second.approved_by.size());
}

}  // extern "C"
