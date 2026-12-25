#include "bvm_cluster.h"
#include "bvm_crypto.h"

#include <arpa/inet.h>
#include <array>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netinet/in.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>

namespace {

constexpr size_t kSignBodyLen = 4u + 4u + 4u + 4u + 8u + BVM_CLUSTER_ID_BYTES + 8u;

void hash_label(const char* s, uint8_t out[BVM_CLUSTER_ID_BYTES]) {
  const size_t n = (s != nullptr) ? std::strlen(s) : 0;
  bvm_sha256(reinterpret_cast<const uint8_t*>(s), n, out);
}

std::string key_hex(const uint8_t id[BVM_CLUSTER_ID_BYTES]) {
  return std::string(reinterpret_cast<const char*>(id), BVM_CLUSTER_ID_BYTES);
}

void msg_sign_bytes(const bvm_cluster_msg_t* m, uint8_t out[kSignBodyLen]) {
  std::memcpy(out + 0, m->magic, 4);
  std::memcpy(out + 4, &m->kind, 4);
  std::memcpy(out + 8, &m->origin_node, 4);
  std::memcpy(out + 12, &m->reserved, 4);
  std::memcpy(out + 16, &m->seq, 8);
  std::memcpy(out + 24, m->key_id, BVM_CLUSTER_ID_BYTES);
  std::memcpy(out + 56, &m->value, 8);
}

}  // namespace

struct bvm_cluster_node {
  mutable std::mutex mu;
  uint32_t node_id = 0;
  uint8_t sk[64]{};
  uint8_t pk[32]{};
  uint64_t tx_seq = 0;
  uint8_t peer_pk[BVM_CLUSTER_MAX_NODES][32]{};
  bool peer_present[BVM_CLUSTER_MAX_NODES]{};
  uint64_t peer_seq[BVM_CLUSTER_MAX_NODES]{};
  std::unordered_map<std::string, std::array<uint64_t, BVM_CLUSTER_MAX_NODES>> spend_pnc;
  std::set<std::string> revoked_kids;
  std::set<std::string> killed_sessions;
  int udp_fd = -1;
  uint16_t udp_port = 0;
};

static void sign_msg(bvm_cluster_node_t* n, uint32_t kind, const uint8_t key_id[32],
                     uint64_t val, bvm_cluster_msg_t* out) {
  std::memset(out, 0, sizeof(*out));
  std::memcpy(out->magic, "BCG1", 4);
  out->kind = kind;
  out->origin_node = n->node_id;
  out->seq = ++n->tx_seq;
  std::memcpy(out->key_id, key_id, BVM_CLUSTER_ID_BYTES);
  out->value = val;
  std::memcpy(out->sender_pk, n->pk, 32);
  uint8_t body[kSignBodyLen]{};
  msg_sign_bytes(out, body);
  bvm_ed25519_sign(body, sizeof(body), n->sk, out->signature);
}

extern "C" {

BVM_API bvm_cluster_node_t* bvm_cluster_create(uint32_t node_id, const uint8_t ed25519_sk[64]) {
  if (node_id >= BVM_CLUSTER_MAX_NODES || ed25519_sk == nullptr) return nullptr;
  auto* n = new bvm_cluster_node();
  n->node_id = node_id;
  std::memcpy(n->sk, ed25519_sk, 64);
  std::memcpy(n->pk, ed25519_sk + 32, 32);
  std::memcpy(n->peer_pk[node_id], n->pk, 32);
  n->peer_present[node_id] = true;
  return n;
}

BVM_API void bvm_cluster_destroy(bvm_cluster_node_t* node) {
  if (node == nullptr) return;
  if (node->udp_fd >= 0) ::close(node->udp_fd);
  bvm_secure_zero(node->sk, sizeof(node->sk));
  delete node;
}

BVM_API int32_t bvm_cluster_add_peer(bvm_cluster_node_t* node, uint32_t peer_id,
                                     const uint8_t peer_pk[32]) {
  if (node == nullptr || peer_id >= BVM_CLUSTER_MAX_NODES || peer_pk == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lk(node->mu);
  std::memcpy(node->peer_pk[peer_id], peer_pk, 32);
  node->peer_present[peer_id] = true;
  return BVM_OK;
}

BVM_API int32_t bvm_cluster_add_spend(bvm_cluster_node_t* node, const char* tenant_id,
                                      uint64_t delta_micros, bvm_cluster_msg_t* out_msg) {
  if (node == nullptr || tenant_id == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t tid[BVM_CLUSTER_ID_BYTES]{};
  hash_label(tenant_id, tid);
  std::lock_guard<std::mutex> lk(node->mu);
  auto& vec = node->spend_pnc[key_hex(tid)];
  vec[node->node_id] += delta_micros;
  if (out_msg != nullptr) sign_msg(node, BVM_GOSSIP_SPEND, tid, vec[node->node_id], out_msg);
  return BVM_OK;
}

BVM_API uint64_t bvm_cluster_global_spend(const bvm_cluster_node_t* node, const char* tenant_id) {
  if (node == nullptr || tenant_id == nullptr) return 0;
  uint8_t tid[BVM_CLUSTER_ID_BYTES]{};
  hash_label(tenant_id, tid);
  std::lock_guard<std::mutex> lk(node->mu);
  auto it = node->spend_pnc.find(key_hex(tid));
  if (it == node->spend_pnc.end()) return 0;
  uint64_t sum = 0;
  for (uint64_t v : it->second) sum += v;
  return sum;
}

BVM_API int32_t bvm_cluster_revoke_kid(bvm_cluster_node_t* node, const char* kid,
                                       bvm_cluster_msg_t* out_msg) {
  if (node == nullptr || kid == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t id[BVM_CLUSTER_ID_BYTES]{};
  hash_label(kid, id);
  std::lock_guard<std::mutex> lk(node->mu);
  node->revoked_kids.insert(key_hex(id));
  if (out_msg != nullptr) sign_msg(node, BVM_GOSSIP_REVOKE_KID, id, 1u, out_msg);
  return BVM_OK;
}

BVM_API int bvm_cluster_is_kid_revoked(const bvm_cluster_node_t* node, const char* kid) {
  if (node == nullptr || kid == nullptr) return 0;
  uint8_t id[BVM_CLUSTER_ID_BYTES]{};
  hash_label(kid, id);
  std::lock_guard<std::mutex> lk(node->mu);
  return node->revoked_kids.count(key_hex(id)) > 0 ? 1 : 0;
}

BVM_API int32_t bvm_cluster_kill_session(bvm_cluster_node_t* node, const char* session_id,
                                         bvm_cluster_msg_t* out_msg) {
  if (node == nullptr || session_id == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t id[BVM_CLUSTER_ID_BYTES]{};
  hash_label(session_id, id);
  std::lock_guard<std::mutex> lk(node->mu);
  node->killed_sessions.insert(key_hex(id));
  if (out_msg != nullptr) sign_msg(node, BVM_GOSSIP_KILL_SESSION, id, 1u, out_msg);
  return BVM_OK;
}

BVM_API int bvm_cluster_is_session_killed(const bvm_cluster_node_t* node, const char* session_id) {
  if (node == nullptr || session_id == nullptr) return 0;
  uint8_t id[BVM_CLUSTER_ID_BYTES]{};
  hash_label(session_id, id);
  std::lock_guard<std::mutex> lk(node->mu);
  return node->killed_sessions.count(key_hex(id)) > 0 ? 1 : 0;
}

BVM_API int32_t bvm_cluster_apply_msg(bvm_cluster_node_t* node, const bvm_cluster_msg_t* msg) {
  if (node == nullptr || msg == nullptr) return BVM_ERR_INVALID_ARG;
  if (std::memcmp(msg->magic, "BCG1", 4) != 0) return BVM_ERR_TAMPERED;
  if (msg->origin_node >= BVM_CLUSTER_MAX_NODES || msg->seq == 0) return BVM_ERR_TAMPERED;
  std::lock_guard<std::mutex> lk(node->mu);
  if (!node->peer_present[msg->origin_node]) return BVM_ERR_AUTH_FAIL;
  const uint8_t* trusted = node->peer_pk[msg->origin_node];
  if (!bvm_ct_equal(trusted, msg->sender_pk, 32)) return BVM_ERR_AUTH_FAIL;
  uint8_t body[kSignBodyLen]{};
  msg_sign_bytes(msg, body);
  if (bvm_ed25519_verify(body, sizeof(body), trusted, msg->signature) != BVM_OK) {
    return BVM_ERR_AUTH_FAIL;
  }
  if (msg->seq > node->peer_seq[msg->origin_node]) node->peer_seq[msg->origin_node] = msg->seq;
  const std::string k = key_hex(msg->key_id);
  if (msg->kind == BVM_GOSSIP_SPEND) {
    auto& vec = node->spend_pnc[k];
    if (msg->value > vec[msg->origin_node]) vec[msg->origin_node] = msg->value;
    return BVM_OK;
  }
  if (msg->kind == BVM_GOSSIP_REVOKE_KID) { node->revoked_kids.insert(k); return BVM_OK; }
  if (msg->kind == BVM_GOSSIP_KILL_SESSION) { node->killed_sessions.insert(k); return BVM_OK; }
  return BVM_ERR_TAMPERED;
}

BVM_API int32_t bvm_cluster_bind_udp(bvm_cluster_node_t* node, const char* host, uint16_t port) {
  if (node == nullptr || host == nullptr) return BVM_ERR_INVALID_ARG;
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return BVM_ERR_INTERNAL;
  const int fl = ::fcntl(fd, F_GETFL, 0);
  if (fl >= 0) ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (::inet_pton(AF_INET, host, &addr.sin_addr) != 1 ||
      ::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return BVM_ERR_INTERNAL;
  }
  socklen_t sl = sizeof(addr);
  if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&addr), &sl) != 0) {
    ::close(fd);
    return BVM_ERR_INTERNAL;
  }
  std::lock_guard<std::mutex> lk(node->mu);
  if (node->udp_fd >= 0) ::close(node->udp_fd);
  node->udp_fd = fd;
  node->udp_port = ntohs(addr.sin_port);
  return BVM_OK;
}

BVM_API uint16_t bvm_cluster_port(const bvm_cluster_node_t* node) {
  return (node != nullptr) ? node->udp_port : 0;
}

BVM_API int32_t bvm_cluster_send_udp(bvm_cluster_node_t* node, const char* host,
                                     uint16_t port, const bvm_cluster_msg_t* msg) {
  if (node == nullptr || host == nullptr || msg == nullptr || node->udp_fd < 0) {
    return BVM_ERR_INVALID_ARG;
  }
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (::inet_pton(AF_INET, host, &addr.sin_addr) != 1) return BVM_ERR_INVALID_ARG;
  const ssize_t n = ::sendto(node->udp_fd, msg, sizeof(*msg), 0,
                             reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr));
  return (n == static_cast<ssize_t>(sizeof(*msg))) ? BVM_OK : BVM_ERR_INTERNAL;
}

BVM_API int32_t bvm_cluster_poll_udp(bvm_cluster_node_t* node, uint32_t* out_applied) {
  if (node == nullptr || node->udp_fd < 0) return BVM_ERR_INVALID_ARG;
  uint32_t applied = 0;
  for (int i = 0; i < 64; ++i) {
    bvm_cluster_msg_t msg{};
    const ssize_t n = ::recvfrom(node->udp_fd, &msg, sizeof(msg), 0, nullptr, nullptr);
    if (n != static_cast<ssize_t>(sizeof(msg))) break;
    if (bvm_cluster_apply_msg(node, &msg) == BVM_OK) ++applied;
  }
  if (out_applied != nullptr) *out_applied = applied;
  return BVM_OK;
}

}  // extern "C"
