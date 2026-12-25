#include "bvm_cluster.h"
#include "bvm_crypto.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

namespace {

void check_cl(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[cluster]: %s\n", name); ++fails; }
}

}  // namespace

int run_cluster_tests() {
  int fails = 0;
  uint8_t pk[3][32]{}, sk[3][64]{}, rogue_pk[32]{}, rogue_sk[64]{};
  for (int i = 0; i < 3; ++i) {
    uint8_t seed[32]{}; seed[0] = static_cast<uint8_t>(0x30 + i);
    bvm_ed25519_keypair(seed, pk[i], sk[i]);
  }
  uint8_t rseed[32]{0xee};
  bvm_ed25519_keypair(rseed, rogue_pk, rogue_sk);

  bvm_cluster_node_t* nodes[3]{};
  for (uint32_t i = 0; i < 3; ++i) {
    nodes[i] = bvm_cluster_create(i, sk[i]);
    check_cl(nodes[i] != nullptr, "create node", fails);
    check_cl(bvm_cluster_bind_udp(nodes[i], "127.0.0.1", 0) == BVM_OK, "bind udp", fails);
  }
  for (uint32_t i = 0; i < 3; ++i) {
    for (uint32_t j = 0; j < 3; ++j) {
      if (i != j) check_cl(bvm_cluster_add_peer(nodes[i], j, pk[j]) == BVM_OK, "add peer", fails);
    }
  }

  auto t0 = std::chrono::steady_clock::now();
  // Concurrent spend on all 3 nodes
  bvm_cluster_msg_t m0{}, m1{}, m2{}, m_krl{}, m_kill{};
  bvm_cluster_add_spend(nodes[0], "tenant-acme", 1000u, &m0);
  bvm_cluster_add_spend(nodes[1], "tenant-acme", 2500u, &m1);
  bvm_cluster_add_spend(nodes[2], "tenant-acme", 500u, &m2);
  bvm_cluster_revoke_kid(nodes[0], "kid-old-2025", &m_krl);
  bvm_cluster_kill_session(nodes[1], "sess-exfil-99", &m_kill);

  const bvm_cluster_msg_t msgs[5] = {m0, m1, m2, m_krl, m_kill};
  for (const auto& m : msgs) {
    for (uint32_t j = 0; j < 3; ++j) {
      if (j != m.origin_node) {
        check_cl(bvm_cluster_send_udp(nodes[m.origin_node], "127.0.0.1",
                                      bvm_cluster_port(nodes[j]), &m) == BVM_OK, "udp send", fails);
      }
    }
  }
  for (int spin = 0; spin < 200; ++spin) {
    bool all_done = true;
    for (uint32_t j = 0; j < 3; ++j) {
      uint32_t got = 0;
      check_cl(bvm_cluster_poll_udp(nodes[j], &got) == BVM_OK, "udp poll", fails);
      if (bvm_cluster_global_spend(nodes[j], "tenant-acme") != 4000u ||
          !bvm_cluster_is_kid_revoked(nodes[j], "kid-old-2025") ||
          !bvm_cluster_is_session_killed(nodes[j], "sess-exfil-99")) {
        all_done = false;
      }
    }
    if (all_done) break;
    std::this_thread::yield();
  }
  const double ms = std::chrono::duration<double, std::milli>(
      std::chrono::steady_clock::now() - t0).count();
  check_cl(ms < 50.0, "converge fast", fails);

  // Verify exact CRDT convergence + idempotency on duplicate delivery
  check_cl(bvm_cluster_apply_msg(nodes[2], &m0) == BVM_OK, "idempotent replay", fails);
  for (uint32_t i = 0; i < 3; ++i) {
    check_cl(bvm_cluster_global_spend(nodes[i], "tenant-acme") == 4000u, "spend converged == 4000", fails);
    check_cl(bvm_cluster_is_kid_revoked(nodes[i], "kid-old-2025") == 1, "krl converged", fails);
    check_cl(bvm_cluster_is_session_killed(nodes[i], "sess-exfil-99") == 1, "kill-switch converged", fails);
  }

  // Verify 100% rejection of forged / tampered / rogue-node gossip frames
  bvm_cluster_msg_t bad = m0;
  bad.value = 99999999u;
  check_cl(bvm_cluster_apply_msg(nodes[1], &bad) == BVM_ERR_AUTH_FAIL, "tampered value rejected", fails);
  bvm_cluster_node_t* rogue = bvm_cluster_create(0, rogue_sk);
  bvm_cluster_msg_t rmsg{};
  bvm_cluster_kill_session(rogue, "sess-innocent", &rmsg);
  check_cl(bvm_cluster_apply_msg(nodes[1], &rmsg) == BVM_ERR_AUTH_FAIL, "rogue node rejected", fails);
  check_cl(bvm_cluster_is_session_killed(nodes[1], "sess-innocent") == 0, "no state pollution", fails);
  bvm_cluster_destroy(rogue);

  for (uint32_t i = 0; i < 3; ++i) bvm_cluster_destroy(nodes[i]);
  return fails;
}
