#ifndef BVM_CLUSTER_H
#define BVM_CLUSTER_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_CLUSTER_MAX_NODES   16u
#define BVM_CLUSTER_ID_BYTES    32u

typedef enum bvm_gossip_kind {
  BVM_GOSSIP_SPEND        = 1,
  BVM_GOSSIP_REVOKE_KID   = 2,
  BVM_GOSSIP_KILL_SESSION = 3
} bvm_gossip_kind_t;

typedef struct bvm_cluster_msg {
  uint8_t magic[4];
  uint32_t kind;
  uint32_t origin_node;
  uint32_t reserved;
  uint64_t seq;
  uint8_t key_id[BVM_CLUSTER_ID_BYTES];
  uint64_t value;
  uint8_t sender_pk[32];
  uint8_t signature[64];
} bvm_cluster_msg_t;

typedef struct bvm_cluster_node bvm_cluster_node_t;

BVM_API bvm_cluster_node_t* bvm_cluster_create(uint32_t node_id, const uint8_t ed25519_sk[64]);
BVM_API void bvm_cluster_destroy(bvm_cluster_node_t* node);
BVM_API int32_t bvm_cluster_add_peer(bvm_cluster_node_t* node, uint32_t peer_id,
                                     const uint8_t peer_pk[32]);

/* CRDT state operations (produce signed gossip delta message if out_msg != NULL) */
BVM_API int32_t bvm_cluster_add_spend(bvm_cluster_node_t* node, const char* tenant_id,
                                      uint64_t delta_micros, bvm_cluster_msg_t* out_msg);
BVM_API uint64_t bvm_cluster_global_spend(const bvm_cluster_node_t* node, const char* tenant_id);

BVM_API int32_t bvm_cluster_revoke_kid(bvm_cluster_node_t* node, const char* kid,
                                       bvm_cluster_msg_t* out_msg);
BVM_API int bvm_cluster_is_kid_revoked(const bvm_cluster_node_t* node, const char* kid);

BVM_API int32_t bvm_cluster_kill_session(bvm_cluster_node_t* node, const char* session_id,
                                         bvm_cluster_msg_t* out_msg);
BVM_API int bvm_cluster_is_session_killed(const bvm_cluster_node_t* node, const char* session_id);

/* Verify Ed25519 signature + anti-replay sequence and merge CRDT delta */
BVM_API int32_t bvm_cluster_apply_msg(bvm_cluster_node_t* node, const bvm_cluster_msg_t* msg);

/* Zero-dep loopback/LAN UDP transport */
BVM_API int32_t bvm_cluster_bind_udp(bvm_cluster_node_t* node, const char* host, uint16_t port);
BVM_API uint16_t bvm_cluster_port(const bvm_cluster_node_t* node);
BVM_API int32_t bvm_cluster_send_udp(bvm_cluster_node_t* node, const char* host,
                                     uint16_t port, const bvm_cluster_msg_t* msg);
BVM_API int32_t bvm_cluster_poll_udp(bvm_cluster_node_t* node, uint32_t* out_applied);

#ifdef __cplusplus
}
#endif

#endif /* BVM_CLUSTER_H */
