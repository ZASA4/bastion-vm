#include "bvm_raft.h"
#include "bvm_crypto.h"

#include <cstddef>
#include <cstring>

struct bvm_raft_node {
  uint8_t id = 0;
  uint8_t n = 0;
  uint8_t sk[64]{};
  uint8_t pks[BVM_RAFT_MAX_NODES][32]{};

  uint8_t role = BVM_RAFT_ROLE_FOLLOWER;
  uint64_t term = 0;
  int voted_for = -1;
  uint32_t votes = 0;

  bvm_raft_entry_t log[BVM_RAFT_MAX_LOG]{};
  uint64_t log_len = 0;  // 1-indexed logical indices 1..log_len
  uint64_t commit_idx = 0;

  uint64_t next_idx[BVM_RAFT_MAX_NODES]{};
  uint64_t match_idx[BVM_RAFT_MAX_NODES]{};

  uint32_t rejected_rpcs = 0;
  ~bvm_raft_node() { bvm_secure_zero(sk, 64); }
};

namespace {

static constexpr size_t kSigOffset = offsetof(bvm_raft_rpc_t, sig);

void sign_rpc(const bvm_raft_node* n, bvm_raft_rpc_t& r) {
  std::memset(r.sig, 0, 64);
  bvm_ed25519_sign(reinterpret_cast<const uint8_t*>(&r), kSigOffset, n->sk, r.sig);
}

bool verify_rpc(const bvm_raft_node* n, const bvm_raft_rpc_t& r) {
  if (r.from_id >= n->n) return false;
  return bvm_ed25519_verify(reinterpret_cast<const uint8_t*>(&r), kSigOffset, n->pks[r.from_id], r.sig) == BVM_OK;
}

uint64_t term_at(const bvm_raft_node* n, uint64_t idx) {
  if (idx == 0 || idx > n->log_len) return 0;
  return n->log[idx - 1u].term;
}

uint64_t last_term(const bvm_raft_node* n) {
  return n->log_len == 0 ? 0 : n->log[n->log_len - 1u].term;
}

void become_follower(bvm_raft_node* n, uint64_t new_term) {
  if (new_term > n->term) { n->term = new_term; n->voted_for = -1; }
  n->role = BVM_RAFT_ROLE_FOLLOWER;
  n->votes = 0;
}

void advance_commit(bvm_raft_node* n) {
  const uint8_t maj = static_cast<uint8_t>(n->n / 2u + 1u);
  for (uint64_t idx = n->log_len; idx > n->commit_idx; --idx) {
    if (term_at(n, idx) != n->term) continue;
    uint8_t cnt = 1;
    for (uint8_t p = 0; p < n->n; ++p) {
      if (p != n->id && n->match_idx[p] >= idx) ++cnt;
    }
    if (cnt >= maj) { n->commit_idx = idx; break; }
  }
}

void fill_append_rpc(const bvm_raft_node* n, uint8_t peer, bvm_raft_rpc_t& r) {
  std::memset(&r, 0, sizeof(r));
  r.rpc_type = BVM_RAFT_RPC_APPEND_REQ;
  r.from_id = n->id;
  r.to_id = peer;
  r.term = n->term;
  r.leader_commit = n->commit_idx;
  const uint64_t ni = n->next_idx[peer] > 0 ? n->next_idx[peer] : 1u;
  r.prev_log_index = ni - 1u;
  r.prev_log_term = term_at(n, r.prev_log_index);
  if (ni <= n->log_len) {
    r.has_entry = 1u;
    r.entry = n->log[ni - 1u];
  }
  sign_rpc(n, r);
}

}  // namespace

extern "C" {

BVM_API bvm_raft_node_t* bvm_raft_create(uint8_t node_id, uint8_t cluster_size,
                                         const uint8_t local_sk[64],
                                         const uint8_t peer_pks[][32]) {
  if (!local_sk || !peer_pks || cluster_size < 1 || cluster_size > BVM_RAFT_MAX_NODES || node_id >= cluster_size) {
    return nullptr;
  }
  auto* node = new bvm_raft_node();
  node->id = node_id;
  node->n = cluster_size;
  std::memcpy(node->sk, local_sk, 64);
  for (uint8_t i = 0; i < cluster_size; ++i) std::memcpy(node->pks[i], peer_pks[i], 32);
  return node;
}

BVM_API void bvm_raft_destroy(bvm_raft_node_t* n) { delete n; }

BVM_API int32_t bvm_raft_start_election(bvm_raft_node_t* n, bvm_raft_rpc_t* out_rpcs,
                                        size_t cap, size_t* out_count) {
  if (!n || !out_count) return BVM_ERR_INVALID_ARG;
  n->term += 1u;
  n->role = BVM_RAFT_ROLE_CANDIDATE;
  n->voted_for = n->id;
  n->votes = 1u;
  size_t emitted = 0;
  for (uint8_t p = 0; p < n->n && emitted < cap; ++p) {
    if (p == n->id) continue;
    bvm_raft_rpc_t& r = out_rpcs[emitted++];
    std::memset(&r, 0, sizeof(r));
    r.rpc_type = BVM_RAFT_RPC_VOTE_REQ;
    r.from_id = n->id;
    r.to_id = p;
    r.term = n->term;
    r.prev_log_index = n->log_len;
    r.prev_log_term = last_term(n);
    sign_rpc(n, r);
  }
  *out_count = emitted;
  if (n->n == 1) n->role = BVM_RAFT_ROLE_LEADER;
  return BVM_OK;
}

BVM_API int32_t bvm_raft_propose(bvm_raft_node_t* n, uint8_t cmd_type,
                                 const uint8_t* payload, size_t len,
                                 bvm_raft_rpc_t* out_rpcs, size_t cap, size_t* out_count) {
  if (!n || !out_count || len > BVM_RAFT_PAYLOAD_MAX || (len > 0 && !payload)) return BVM_ERR_INVALID_ARG;
  if (n->role != BVM_RAFT_ROLE_LEADER) return BVM_ERR_AUTH_FAIL;
  if (n->log_len >= BVM_RAFT_MAX_LOG) return BVM_ERR_BUFFER_TOO_SMALL;
  bvm_raft_entry_t& e = n->log[n->log_len];
  e.term = n->term;
  e.index = n->log_len + 1u;
  e.cmd_type = cmd_type;
  e.payload_len = static_cast<uint8_t>(len);
  std::memset(e.payload, 0, sizeof(e.payload));
  if (len > 0) std::memcpy(e.payload, payload, len);
  n->log_len += 1u;
  n->match_idx[n->id] = n->log_len;
  return bvm_raft_heartbeat(n, out_rpcs, cap, out_count);
}

BVM_API int32_t bvm_raft_heartbeat(bvm_raft_node_t* n, bvm_raft_rpc_t* out_rpcs,
                                   size_t cap, size_t* out_count) {
  if (!n || !out_count) return BVM_ERR_INVALID_ARG;
  *out_count = 0;
  if (n->role != BVM_RAFT_ROLE_LEADER) return BVM_ERR_AUTH_FAIL;
  size_t emitted = 0;
  for (uint8_t p = 0; p < n->n && emitted < cap; ++p) {
    if (p == n->id) continue;
    fill_append_rpc(n, p, out_rpcs[emitted++]);
  }
  *out_count = emitted;
  return BVM_OK;
}

BVM_API int32_t bvm_raft_handle_rpc(bvm_raft_node_t* n, const bvm_raft_rpc_t* in,
                                    bvm_raft_rpc_t* out_reply, int* out_has_reply) {
  if (!n || !in || !out_reply || !out_has_reply) return BVM_ERR_INVALID_ARG;
  *out_has_reply = 0;
  if (!verify_rpc(n, *in)) { ++n->rejected_rpcs; return BVM_ERR_AUTH_FAIL; }
  if (in->to_id != n->id) return BVM_OK;

  if (in->rpc_type == BVM_RAFT_RPC_VOTE_REQ) {
    if (in->term > n->term) become_follower(n, in->term);
    bool grant = false;
    const bool log_ok = (in->prev_log_term > last_term(n)) ||
                        (in->prev_log_term == last_term(n) && in->prev_log_index >= n->log_len);
    if (in->term == n->term && (n->voted_for == -1 || n->voted_for == in->from_id) && log_ok) {
      n->voted_for = in->from_id;
      grant = true;
    }
    std::memset(out_reply, 0, sizeof(*out_reply));
    out_reply->rpc_type = BVM_RAFT_RPC_VOTE_RESP;
    out_reply->from_id = n->id; out_reply->to_id = in->from_id;
    out_reply->term = n->term; out_reply->granted_or_ok = grant ? 1u : 0u;
    sign_rpc(n, *out_reply);
    *out_has_reply = 1;
    return BVM_OK;
  }
  if (in->rpc_type == BVM_RAFT_RPC_VOTE_RESP) {
    if (in->term > n->term) { become_follower(n, in->term); return BVM_OK; }
    if (n->role == BVM_RAFT_ROLE_CANDIDATE && in->term == n->term && in->granted_or_ok) {
      ++n->votes;
      if (n->votes >= static_cast<uint32_t>(n->n / 2u + 1u)) {
        n->role = BVM_RAFT_ROLE_LEADER;
        for (uint8_t p = 0; p < n->n; ++p) {
          n->next_idx[p] = n->log_len + 1u;
          n->match_idx[p] = (p == n->id) ? n->log_len : 0u;
        }
      }
    }
    return BVM_OK;
  }
  if (in->rpc_type == BVM_RAFT_RPC_APPEND_REQ) {
    std::memset(out_reply, 0, sizeof(*out_reply));
    out_reply->rpc_type = BVM_RAFT_RPC_APPEND_RESP;
    out_reply->from_id = n->id; out_reply->to_id = in->from_id;
    if (in->term < n->term) {
      out_reply->term = n->term; out_reply->granted_or_ok = 0u;
      sign_rpc(n, *out_reply); *out_has_reply = 1; return BVM_OK;
    }
    become_follower(n, in->term);
    out_reply->term = n->term;
    if (in->prev_log_index > n->log_len ||
        (in->prev_log_index > 0 && term_at(n, in->prev_log_index) != in->prev_log_term)) {
      out_reply->granted_or_ok = 0u; out_reply->match_index = n->log_len;
      sign_rpc(n, *out_reply); *out_has_reply = 1; return BVM_OK;
    }
    if (in->has_entry && in->entry.index > 0 && in->entry.index <= BVM_RAFT_MAX_LOG) {
      const uint64_t idx = in->entry.index;
      if (idx <= n->log_len && term_at(n, idx) != in->entry.term) n->log_len = idx - 1u;
      if (idx > n->log_len) { n->log[idx - 1u] = in->entry; n->log_len = idx; }
    }
    if (in->leader_commit > n->commit_idx) {
      n->commit_idx = in->leader_commit < n->log_len ? in->leader_commit : n->log_len;
    }
    out_reply->granted_or_ok = 1u; out_reply->match_index = n->log_len;
    sign_rpc(n, *out_reply); *out_has_reply = 1;
    return BVM_OK;
  }
  if (in->rpc_type == BVM_RAFT_RPC_APPEND_RESP) {
    if (in->term > n->term) { become_follower(n, in->term); return BVM_OK; }
    if (n->role != BVM_RAFT_ROLE_LEADER || in->term != n->term) return BVM_OK;
    if (in->granted_or_ok) {
      if (in->match_index > n->match_idx[in->from_id]) n->match_idx[in->from_id] = in->match_index;
      n->next_idx[in->from_id] = n->match_idx[in->from_id] + 1u;
      advance_commit(n);
    } else if (n->next_idx[in->from_id] > 1u) {
      n->next_idx[in->from_id] -= 1u;
    }
    return BVM_OK;
  }
  return BVM_ERR_INVALID_ARG;
}

BVM_API uint8_t bvm_raft_role(const bvm_raft_node_t* n) { return n ? n->role : 0u; }
BVM_API uint64_t bvm_raft_term(const bvm_raft_node_t* n) { return n ? n->term : 0u; }
BVM_API uint64_t bvm_raft_commit_index(const bvm_raft_node_t* n) { return n ? n->commit_idx : 0u; }
BVM_API uint64_t bvm_raft_last_index(const bvm_raft_node_t* n) { return n ? n->log_len : 0u; }
BVM_API uint32_t bvm_raft_rejected_rpcs(const bvm_raft_node_t* n) { return n ? n->rejected_rpcs : 0u; }
BVM_API int32_t bvm_raft_entry_at(const bvm_raft_node_t* n, uint64_t index, bvm_raft_entry_t* out) {
  if (!n || !out || index == 0 || index > n->log_len) return BVM_ERR_NOT_FOUND;
  *out = n->log[index - 1u];
  return BVM_OK;
}

}  // extern "C"
