#include "bvm_raft.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

void chk_rf(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[raft]: %s\n", name); ++fails; }
}

void deliver_all(std::vector<bvm_raft_node_t*>& nodes, bvm_raft_rpc_t* rpcs, size_t cnt, int dead_id) {
  for (size_t i = 0; i < cnt; ++i) {
    if (rpcs[i].from_id == dead_id || rpcs[i].to_id == dead_id) continue;
    bvm_raft_rpc_t rep{}; int has_rep = 0;
    bvm_raft_handle_rpc(nodes[rpcs[i].to_id], &rpcs[i], &rep, &has_rep);
    if (has_rep && rep.to_id != dead_id) {
      bvm_raft_rpc_t rep2{}; int h2 = 0;
      bvm_raft_handle_rpc(nodes[rep.to_id], &rep, &rep2, &h2);
    }
  }
}

}  // namespace

int run_raft_tests() {
  int fails = 0;
  constexpr uint8_t N = 5;
  uint8_t pks[N][32]{}, sks[N][64]{};
  for (uint8_t i = 0; i < N; ++i) {
    uint8_t seed[32]{}; seed[0] = static_cast<uint8_t>(0x10 + i);
    bvm_ed25519_keypair(seed, pks[i], sks[i]);
  }
  std::vector<bvm_raft_node_t*> nodes(N);
  for (uint8_t i = 0; i < N; ++i) nodes[i] = bvm_raft_create(i, N, sks[i], pks);

  // 1. Elect node 0
  bvm_raft_rpc_t rpcs[16]{}; size_t cnt = 0;
  chk_rf(bvm_raft_start_election(nodes[0], rpcs, 16, &cnt) == BVM_OK && cnt == 4, "election rpcs", fails);
  deliver_all(nodes, rpcs, cnt, -1);
  chk_rf(bvm_raft_role(nodes[0]) == BVM_RAFT_ROLE_LEADER, "node 0 leader", fails);

  // 2. Replicate 50 signed POLICY_BUNDLE / KRL_REVOKE / TENANT_QUARANTINE entries
  for (int k = 0; k < 50; ++k) {
    uint8_t pay[16]{}; std::snprintf(reinterpret_cast<char*>(pay), sizeof(pay), "pol-%03d", k);
    const uint8_t cmd = static_cast<uint8_t>((k % 3) + 1);
    chk_rf(bvm_raft_propose(nodes[0], cmd, pay, 7, rpcs, 16, &cnt) == BVM_OK, "propose", fails);
    deliver_all(nodes, rpcs, cnt, -1);
  }
  chk_rf(bvm_raft_commit_index(nodes[0]) == 50u, "50 committed on leader", fails);
  // One heartbeat propagates final leader_commit=50 to followers
  bvm_raft_heartbeat(nodes[0], rpcs, 16, &cnt);
  deliver_all(nodes, rpcs, cnt, -1);
  for (uint8_t i = 0; i < N; ++i) {
    chk_rf(bvm_raft_commit_index(nodes[i]) == 50u && bvm_raft_last_index(nodes[i]) == 50u, "all 5 nodes synced", fails);
  }

  // 3. Reject rogue unsigned/forged RPC 100%
  bvm_raft_rpc_t rogue = rpcs[0];
  rogue.term = 999;
  bvm_raft_rpc_t dummy{}; int hd = 0;
  chk_rf(bvm_raft_handle_rpc(nodes[1], &rogue, &dummy, &hd) == BVM_ERR_AUTH_FAIL, "rogue rpc rejected", fails);
  chk_rf(bvm_raft_rejected_rpcs(nodes[1]) == 1u && bvm_raft_term(nodes[1]) < 999u, "term untouched", fails);

  // 4. Partition node 0 -> elect node 2 -> commit entry 51 with zero loss
  bvm_raft_start_election(nodes[2], rpcs, 16, &cnt);
  deliver_all(nodes, rpcs, cnt, 0);
  chk_rf(bvm_raft_role(nodes[2]) == BVM_RAFT_ROLE_LEADER, "node 2 failover leader", fails);
  const uint8_t krl_pay[] = "kid-compromised";
  bvm_raft_propose(nodes[2], BVM_RAFT_CMD_KRL_REVOKE, krl_pay, sizeof(krl_pay) - 1, rpcs, 16, &cnt);
  deliver_all(nodes, rpcs, cnt, 0);
  chk_rf(bvm_raft_commit_index(nodes[2]) == 51u, "failover committed 51", fails);
  bvm_raft_entry_t e{};
  chk_rf(bvm_raft_entry_at(nodes[2], 51, &e) == BVM_OK && e.cmd_type == BVM_RAFT_CMD_KRL_REVOKE, "entry 51 preserved", fails);

  for (auto* n : nodes) bvm_raft_destroy(n);
  return fails;
}
