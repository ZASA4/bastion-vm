#ifndef BVM_RAFT_H
#define BVM_RAFT_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_RAFT_MAX_NODES    16u
#define BVM_RAFT_MAX_LOG      256u
#define BVM_RAFT_PAYLOAD_MAX  96u

#define BVM_RAFT_ROLE_FOLLOWER   0u
#define BVM_RAFT_ROLE_CANDIDATE  1u
#define BVM_RAFT_ROLE_LEADER     2u

#define BVM_RAFT_CMD_NONE               0u
#define BVM_RAFT_CMD_POLICY_BUNDLE      1u
#define BVM_RAFT_CMD_KRL_REVOKE         2u
#define BVM_RAFT_CMD_TENANT_QUARANTINE  3u

#define BVM_RAFT_RPC_VOTE_REQ     1u
#define BVM_RAFT_RPC_VOTE_RESP    2u
#define BVM_RAFT_RPC_APPEND_REQ   3u
#define BVM_RAFT_RPC_APPEND_RESP  4u

typedef struct bvm_raft_entry_s {
  uint64_t term;
  uint64_t index;
  uint8_t cmd_type;
  uint8_t payload_len;
  uint8_t payload[BVM_RAFT_PAYLOAD_MAX];
} bvm_raft_entry_t;

typedef struct bvm_raft_rpc_s {
  uint8_t rpc_type;
  uint8_t from_id;
  uint8_t to_id;
  uint8_t granted_or_ok;
  uint64_t term;
  uint64_t prev_log_index;
  uint64_t prev_log_term;
  uint64_t leader_commit;
  uint64_t match_index;
  uint8_t has_entry;
  bvm_raft_entry_t entry;
  uint8_t sig[64];
} bvm_raft_rpc_t;

typedef struct bvm_raft_node bvm_raft_node_t;

BVM_API bvm_raft_node_t* bvm_raft_create(uint8_t node_id, uint8_t cluster_size,
                                         const uint8_t local_sk[64],
                                         const uint8_t peer_pks[][32]);
BVM_API void bvm_raft_destroy(bvm_raft_node_t* n);

/* Trigger election timeout on a follower/candidate, emitting VoteReq RPCs. */
BVM_API int32_t bvm_raft_start_election(bvm_raft_node_t* n, bvm_raft_rpc_t* out_rpcs,
                                        size_t cap, size_t* out_count);

/* Propose a command on the leader, emitting AppendEntries RPCs to peers. */
BVM_API int32_t bvm_raft_propose(bvm_raft_node_t* n, uint8_t cmd_type,
                                 const uint8_t* payload, size_t len,
                                 bvm_raft_rpc_t* out_rpcs, size_t cap, size_t* out_count);

/* Leader heartbeat / replication sync for lagging followers. */
BVM_API int32_t bvm_raft_heartbeat(bvm_raft_node_t* n, bvm_raft_rpc_t* out_rpcs,
                                   size_t cap, size_t* out_count);

/* Process an inbound Ed25519-signed RPC; rogue/unsigned RPCs rejected with BVM_ERR_AUTH_FAIL. */
BVM_API int32_t bvm_raft_handle_rpc(bvm_raft_node_t* n, const bvm_raft_rpc_t* in_rpc,
                                    bvm_raft_rpc_t* out_reply, int* out_has_reply);

BVM_API uint8_t bvm_raft_role(const bvm_raft_node_t* n);
BVM_API uint64_t bvm_raft_term(const bvm_raft_node_t* n);
BVM_API uint64_t bvm_raft_commit_index(const bvm_raft_node_t* n);
BVM_API uint64_t bvm_raft_last_index(const bvm_raft_node_t* n);
BVM_API int32_t bvm_raft_entry_at(const bvm_raft_node_t* n, uint64_t index, bvm_raft_entry_t* out);
BVM_API uint32_t bvm_raft_rejected_rpcs(const bvm_raft_node_t* n);

#ifdef __cplusplus
}
#endif

#endif /* BVM_RAFT_H */
