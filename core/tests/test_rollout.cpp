#include "bvm_rollout.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void check_rl(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[rollout]: %s\n", name); ++fails; }
}

bvm_policy_bundle_t make_bundle(const char* dsl, uint64_t ver, const uint8_t sk[64]) {
  bvm_program_t prog{};
  bvm_compile(dsl, std::strlen(dsl), &prog);
  bvm_policy_bundle_t b{};
  bvm_bundle_sign(&prog, ver, 1700000000ULL + ver, "acme", sk, &b);
  return b;
}

}  // namespace

int run_rollout_tests() {
  int fails = 0;
  uint8_t seed[32]{0x71}, pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);
  bvm_ledger_t* ledger = bvm_ledger_create(sk);

  const char* stable_dsl = "ALLOW when tool == \"read\" and amount <= 100\n";
  const char* healthy_dsl = "ALLOW when tool == \"read\" and amount <= 200\n";
  const char* hostile_dsl = "DENY when tool == \"read\"\n";
  auto b_stable = make_bundle(stable_dsl, 1, sk);
  auto b_healthy = make_bundle(healthy_dsl, 2, sk);
  auto b_hostile = make_bundle(hostile_dsl, 3, sk);

  bvm_rollout_cfg_t cfg{};
  cfg.min_samples = 10u;
  cfg.max_deny_rate_delta = 0.25;
  cfg.max_p99_us = 500.0;
  std::memcpy(cfg.trusted_pk, pk, 32);

  bvm_rollout_t* r = bvm_rollout_create(&b_stable, &cfg);
  check_rl(r != nullptr, "create rollout", fails);
  bvm_request_ctx_t ctx{"read", "dev", "/ws/a", 20.0, 0};
  bvm_exec_result_t res{};

  // Deterministic 10% and 50% split accuracy across 1,000 requests
  check_rl(bvm_rollout_start_canary(r, &b_healthy, 10u) == BVM_OK, "start 10% canary", fails);
  int hit10 = 0;
  for (int i = 0; i < 1000; ++i) {
    char rid[32]{}; std::snprintf(rid, sizeof(rid), "req-%d", i);
    int used = 0;
    check_rl(bvm_rollout_eval(r, "acme", rid, &ctx, 256, 5.0, ledger, &res, &used) == BVM_OK, "eval 10", fails);
    hit10 += used;
  }
  check_rl(hit10 >= 60 && hit10 <= 140, "10% split accuracy", fails);

  check_rl(bvm_rollout_set_pct(r, 50u) == BVM_OK, "ramp to 50%", fails);
  int hit50 = 0;
  for (int i = 0; i < 1000; ++i) {
    char rid[32]{}; std::snprintf(rid, sizeof(rid), "req50-%d", i);
    int used = 0;
    bvm_rollout_eval(r, "acme", rid, &ctx, 256, 5.0, ledger, &res, &used);
    hit50 += used;
  }
  check_rl(hit50 >= 440 && hit50 <= 560, "50% split accuracy", fails);

  check_rl(bvm_rollout_set_pct(r, 100u) == BVM_OK, "ramp to 100%", fails);
  check_rl(bvm_rollout_promote(r) == BVM_OK, "promote healthy", fails);
  bvm_rollout_stats_t st{};
  bvm_rollout_stats(r, &st);
  check_rl(st.state == BVM_ROLLOUT_PROMOTED && st.stable_version == 2u, "promoted v2", fails);

  // Hostile overly-strict policy triggers automatic instant rollback + ledger entry
  const uint64_t pre_ledger = bvm_ledger_count(ledger);
  check_rl(bvm_rollout_start_canary(r, &b_hostile, 100u) == BVM_OK, "start hostile canary", fails);
  for (int i = 0; i < 20; ++i) {
    char rid[32]{}; std::snprintf(rid, sizeof(rid), "hreq-%d", i);
    int used = 0;
    bvm_rollout_eval(r, "acme", rid, &ctx, 256, 5.0, ledger, &res, &used);
  }
  bvm_rollout_stats(r, &st);
  check_rl(st.state == BVM_ROLLOUT_ROLLED_BACK && st.rollback_count == 1u && st.canary_pct == 0u,
           "auto-rollback tripped", fails);
  check_rl(bvm_ledger_count(ledger) == pre_ledger + 1u, "rollback logged in ledger", fails);
  check_rl(bvm_rollout_eval(r, "acme", "post-rb", &ctx, 256, 5.0, ledger, &res, nullptr) == BVM_OK &&
           res.verdict == BVM_VERDICT_ALLOW, "stable policy serves post-rollback", fails);

  bvm_rollout_destroy(r);
  bvm_ledger_destroy(ledger);
  return fails;
}
