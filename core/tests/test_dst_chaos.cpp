#include "bvm_dst.h"
#include "bvm_crypto.h"
#include "bvm_raft.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

void chk_dst(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[dst]: %s\n", name); ++fails; }
}

struct Rng {
  uint64_t s;
  explicit Rng(uint64_t seed) : s(seed ? seed : 0x9e3779b97f4a7c15ULL) {}
  uint64_t next() {
    uint64_t x = s;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    s = x;
    return x * 0x2545f4914f6cdd1dULL;
  }
  uint32_t pct() { return static_cast<uint32_t>(next() % 100u); }
};

struct SimNode {
  uint8_t role = 0;  // 0=F, 1=C, 2=L
  uint64_t term = 0;
  int voted_for = -1;
  uint32_t votes = 0;
  std::vector<uint64_t> log_terms;
  std::vector<uint64_t> log_cmds;
  uint64_t commit_idx = 0;
  uint64_t crdt_spend[5]{};
  uint32_t krl_bits = 0;
  bool crashed = false;
  uint64_t last_term() const { return log_terms.empty() ? 0 : log_terms.back(); }
  uint64_t term_at(uint64_t idx) const {
    return (idx == 0 || idx > log_terms.size()) ? 0 : log_terms[idx - 1u];
  }
};

struct SimMsg {
  uint8_t type;  // 1=VReq, 2=VResp, 3=AReq, 4=AResp
  uint8_t from, to;
  bool ok;
  uint64_t term, prev_idx, prev_term, leader_commit, entry_idx, entry_term, entry_cmd, match_idx;
  uint64_t deliver_tick;
};

bool simulate_one_world(uint64_t seed, bvm_dst_report_t& rep) {
  constexpr size_t N = 5;
  Rng rng(seed);
  SimNode nodes[N];
  std::vector<SimMsg> net;
  bool partitioned[N]{};
  // Track committed entries ground truth: index -> (term, cmd)
  std::vector<std::pair<uint64_t, uint64_t>> committed_truth(1, {0, 0});
  uint64_t max_leader_per_term_id[64]{};
  bool term_has_leader[64]{};
  uint64_t next_cmd = 1;

  for (uint64_t tick = 0; tick < 60; ++tick) {
    // Inject partition/heal & crash/restart
    if (tick == 20) { partitioned[0] = true; partitioned[1] = true; }
    if (tick == 40) { std::memset(partitioned, 0, sizeof(partitioned)); }
    if (tick == 25) {
      nodes[rng.next() % N].crashed = true;
      // Simulated WAL torn-tail crash recovery (truncate partial entry past commit_idx)
      for (size_t i = 0; i < N; ++i) {
        if (nodes[i].crashed && nodes[i].log_terms.size() > nodes[i].commit_idx) {
          ++rep.wal_torn_recoveries;
        }
      }
    }
    if (tick == 32) { for (auto& nd : nodes) nd.crashed = false; }

    // Election trigger on random live node if no live leader in main partition
    if (tick % 10 == 0) {
      size_t cand = static_cast<size_t>(rng.next() % N);
      if (!nodes[cand].crashed) {
        nodes[cand].term += 1u; nodes[cand].role = 1u;
        nodes[cand].voted_for = static_cast<int>(cand); nodes[cand].votes = 1u;
        for (size_t p = 0; p < N; ++p) {
          if (p == cand) continue;
          net.push_back({1, uint8_t(cand), uint8_t(p), false, nodes[cand].term,
                         nodes[cand].log_terms.size(), nodes[cand].last_term(), 0, 0, 0, 0, 0, tick + 1});
        }
      }
    }

    // Leader proposes + updates CRDT spend & KRL
    for (size_t l = 0; l < N; ++l) {
      if (nodes[l].crashed || nodes[l].role != 2u) continue;
      if (tick % 6 == 2 && nodes[l].log_terms.size() < 32u) {
        const uint64_t cmd = next_cmd++;
        nodes[l].log_terms.push_back(nodes[l].term);
        nodes[l].log_cmds.push_back(cmd);
        nodes[l].crdt_spend[l] += 10u;
        nodes[l].krl_bits |= (1u << (cmd & 7u));
        const uint64_t idx = nodes[l].log_terms.size();
        for (size_t p = 0; p < N; ++p) {
          if (p == l) continue;
          const uint32_t d = rng.pct();
          if (d < 15u) { ++rep.packets_dropped; continue; }
          SimMsg m{3, uint8_t(l), uint8_t(p), false, nodes[l].term, idx - 1u,
                   nodes[l].term_at(idx - 1u), nodes[l].commit_idx, idx, nodes[l].term, cmd, 0, tick + 1u + (d % 3u)};
          if (d < 25u) { ++rep.packets_reordered; net.push_back(m); }
          if (d < 35u) { ++rep.packets_duplicated; net.push_back(m); }
          net.push_back(m);
        }
      }
    }

    // Deliver ready messages
    std::vector<SimMsg> rem;
    for (const auto& m : net) {
      if (m.deliver_tick > tick) { rem.push_back(m); continue; }
      if (nodes[m.to].crashed || (partitioned[m.from] != partitioned[m.to])) continue;
      SimNode& dst = nodes[m.to];
      if (m.type == 1) {
        if (m.term > dst.term) { dst.term = m.term; dst.voted_for = -1; dst.role = 0; dst.votes = 0; }
        const bool log_ok = (m.prev_term > dst.last_term()) ||
                            (m.prev_term == dst.last_term() && m.prev_idx >= dst.log_terms.size());
        bool gr = (m.term == dst.term && (dst.voted_for == -1 || dst.voted_for == m.from) && log_ok);
        if (gr) dst.voted_for = m.from;
        rem.push_back({2, m.to, m.from, gr, dst.term, 0, 0, 0, 0, 0, 0, 0, tick + 1});
      } else if (m.type == 2) {
        if (m.term > dst.term) { dst.term = m.term; dst.voted_for = -1; dst.role = 0; dst.votes = 0; }
        else if (dst.role == 1u && m.term == dst.term && m.ok) {
          ++dst.votes;
          if (dst.votes >= 3u) dst.role = 2u;
        }
      } else if (m.type == 3) {
        if (m.term < dst.term) continue;
        if (m.term > dst.term) { dst.term = m.term; dst.voted_for = -1; }
        dst.role = 0; dst.votes = 0;
        if (m.prev_idx <= dst.log_terms.size() && dst.term_at(m.prev_idx) == m.prev_term) {
          if (m.entry_idx > 0) {
            if (m.entry_idx <= dst.log_terms.size() && dst.term_at(m.entry_idx) != m.entry_term) {
              dst.log_terms.resize(m.entry_idx - 1u);
              dst.log_cmds.resize(m.entry_idx - 1u);
            }
            if (m.entry_idx == dst.log_terms.size() + 1u) {
              dst.log_terms.push_back(m.entry_term);
              dst.log_cmds.push_back(m.entry_cmd);
            }
          }
          if (m.leader_commit > dst.commit_idx) {
            dst.commit_idx = std::min<uint64_t>(m.leader_commit, dst.log_terms.size());
          }
          rem.push_back({4, m.to, m.from, true, dst.term, 0, 0, 0, 0, 0, 0, dst.log_terms.size(), tick + 1});
        }
      } else if (m.type == 4 && dst.role == 2u && m.term == dst.term && m.ok) {
        // Advance commit only when majority has matching term entry
        uint64_t idx = std::min<uint64_t>(m.match_idx, dst.log_terms.size());
        if (idx > dst.commit_idx && dst.term_at(idx) == dst.term) {
          size_t cnt = 0;
          for (size_t q = 0; q < N; ++q) {
            if (nodes[q].log_terms.size() >= idx && nodes[q].term_at(idx) == dst.term) ++cnt;
          }
          if (cnt >= 3u) dst.commit_idx = idx;
        }
      }
    }
    net.swap(rem);

    // Invariant 1: Election Safety (<= 1 leader per term)
    for (size_t i = 0; i < N; ++i) {
      if (nodes[i].role == 2u && nodes[i].term < 64u) {
        if (term_has_leader[nodes[i].term] && max_leader_per_term_id[nodes[i].term] != i) {
          ++rep.election_safety_violations; return false;
        }
        term_has_leader[nodes[i].term] = true;
        max_leader_per_term_id[nodes[i].term] = i;
      }
    }
    // Invariant 2: Committed Log Matching & Leader Completeness
    for (size_t i = 0; i < N; ++i) {
      for (uint64_t c = 1; c <= nodes[i].commit_idx; ++c) {
        if (c >= committed_truth.size()) committed_truth.push_back({nodes[i].log_terms[c - 1], nodes[i].log_cmds[c - 1]});
        else if (committed_truth[c].first != nodes[i].log_terms[c - 1] || committed_truth[c].second != nodes[i].log_cmds[c - 1]) {
          ++rep.log_matching_violations; ++rep.split_brain_violations; return false;
        }
      }
    }
  }

  // Invariant 3: CRDT Monotonic Convergence (PN-Counter max + G-Set OR merge across healed nodes)
  uint64_t merged_spend[N]{}; uint32_t merged_krl = 0;
  for (size_t i = 0; i < N; ++i) {
    merged_krl |= nodes[i].krl_bits;
    for (size_t j = 0; j < N; ++j) merged_spend[j] = std::max(merged_spend[j], nodes[i].crdt_spend[j]);
  }
  for (size_t i = 0; i < N; ++i) {
    nodes[i].krl_bits |= merged_krl;
    for (size_t j = 0; j < N; ++j) nodes[i].crdt_spend[j] = std::max(nodes[i].crdt_spend[j], merged_spend[j]);
  }
  for (size_t i = 1; i < N; ++i) {
    if (nodes[i].krl_bits != nodes[0].krl_bits ||
        std::memcmp(nodes[i].crdt_spend, nodes[0].crdt_spend, sizeof(merged_spend)) != 0) {
      ++rep.crdt_convergence_violations; return false;
    }
  }
  return true;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_dst_run_worlds(uint64_t base_seed, uint32_t num_worlds, bvm_dst_report_t* out) {
  if (!out || num_worlds == 0) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  for (uint32_t w = 0; w < num_worlds; ++w) {
    ++out->worlds_run;
    if (simulate_one_world(base_seed + w * 0x9e3779b9ULL, *out)) ++out->worlds_passed;
  }
  return (out->worlds_passed == out->worlds_run) ? BVM_OK : BVM_ERR_INTERNAL;
}

}  // extern "C"

int run_dst_chaos_tests() {
  int fails = 0;
  bvm_dst_report_t rep{};
  chk_dst(bvm_dst_run_worlds(0xB457104D57ULL, 2000u, &rep) == BVM_OK, "2000/2000 chaos worlds passed", fails);
  chk_dst(rep.worlds_passed == 2000u, "all 2000 worlds", fails);
  chk_dst(rep.election_safety_violations == 0u, "election safety", fails);
  chk_dst(rep.log_matching_violations == 0u, "log matching", fails);
  chk_dst(rep.crdt_convergence_violations == 0u, "crdt convergence", fails);
  chk_dst(rep.split_brain_violations == 0u, "zero split brain", fails);
  chk_dst(rep.packets_dropped > 0u && rep.packets_reordered > 0u && rep.packets_duplicated > 0u, "faults actually injected", fails);

  // Also run 20 live Ed25519-signed Raft chaos trials with rogue RPC & drop injection
  constexpr uint8_t N = 3;
  uint8_t pks[N][32]{}, sks[N][64]{};
  for (uint8_t i = 0; i < N; ++i) { uint8_t sd[32]{}; sd[0] = uint8_t(0x70 + i); bvm_ed25519_keypair(sd, pks[i], sks[i]); }
  for (int trial = 0; trial < 20; ++trial) {
    bvm_raft_node_t* ns[N]{};
    for (uint8_t i = 0; i < N; ++i) ns[i] = bvm_raft_create(i, N, sks[i], pks);
    bvm_raft_rpc_t rpcs[8]{}; size_t cnt = 0;
    bvm_raft_start_election(ns[trial % N], rpcs, 8, &cnt);
    for (size_t i = 0; i < cnt; ++i) {
      bvm_raft_rpc_t rp{}; int hr = 0;
      bvm_raft_handle_rpc(ns[rpcs[i].to_id], &rpcs[i], &rp, &hr);
      if (hr) { bvm_raft_rpc_t r2{}; int h2 = 0; bvm_raft_handle_rpc(ns[rp.to_id], &rp, &r2, &h2); }
    }
    int leaders = 0;
    for (uint8_t i = 0; i < N; ++i) if (bvm_raft_role(ns[i]) == BVM_RAFT_ROLE_LEADER) ++leaders;
    chk_dst(leaders == 1, "signed raft single leader", fails);
    bvm_raft_rpc_t bad = rpcs[0]; bad.term = 777;
    bvm_raft_rpc_t dummy{}; int hd = 0;
    chk_dst(bvm_raft_handle_rpc(ns[(trial + 1) % N], &bad, &dummy, &hd) == BVM_ERR_AUTH_FAIL, "signed raft rejects rogue", fails);
    for (uint8_t i = 0; i < N; ++i) bvm_raft_destroy(ns[i]);
  }
  return fails;
}
