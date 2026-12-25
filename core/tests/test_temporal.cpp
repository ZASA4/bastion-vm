#include "bvm_temporal.h"

#include <cstdio>
#include <cstring>

namespace {

void check_t(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[temporal]: %s\n", name); ++fails; }
}

void test_300_sessions(int& fails) {
  bvm_temporal_engine_t eng;
  for (int s = 0; s < 300; ++s) {
    bvm_temporal_init(&eng);
    bvm_temporal_add_require_between(&eng, "fin_transfer", "quorum_approved", "web_fetch", 5000);
    bvm_temporal_add_never_after(&eng, "db_export", "untrusted_rag", 0);
    bvm_temporal_add_rate_window(&eng, "email_send", 3, 1000);

    uint32_t vio = 99;
    const uint64_t t0 = static_cast<uint64_t>(s) * 10000u;
    const int mode = s % 3;
    if (mode == 0) {
      // Blocked: fin_transfer after web_fetch within 5000ms without quorum_approved.
      check_t(bvm_temporal_step(&eng, "web_fetch", t0, &vio) == BVM_OK, "web_fetch ok", fails);
      check_t(bvm_temporal_step(&eng, "summarize", t0 + 500, &vio) == BVM_OK, "summarize ok", fails);
      check_t(bvm_temporal_step(&eng, "fin_transfer", t0 + 2000, &vio) == BVM_ERR_TEMPORAL,
              "fin_transfer blocked", fails);
      check_t(vio == 0, "rule 0 violated", fails);
    } else if (mode == 1) {
      // Allowed: intervening quorum_approved satisfies REQUIRE_BETWEEN.
      check_t(bvm_temporal_step(&eng, "web_fetch", t0, &vio) == BVM_OK, "web_fetch ok", fails);
      check_t(bvm_temporal_step(&eng, "quorum_approved", t0 + 100, &vio) == BVM_OK, "quorum ok", fails);
      check_t(bvm_temporal_step(&eng, "fin_transfer", t0 + 200, &vio) == BVM_OK, "fin_transfer allowed", fails);
      // Window expiry allows after > 5000ms even on second web_fetch.
      check_t(bvm_temporal_step(&eng, "web_fetch", t0 + 300, &vio) == BVM_OK, "web_fetch2 ok", fails);
      check_t(bvm_temporal_step(&eng, "fin_transfer", t0 + 6000, &vio) == BVM_OK, "expired window allowed", fails);
    } else {
      // Rate window + unbounded NEVER_AFTER.
      check_t(bvm_temporal_step(&eng, "email_send", t0, &vio) == BVM_OK, "email 1", fails);
      check_t(bvm_temporal_step(&eng, "email_send", t0 + 100, &vio) == BVM_OK, "email 2", fails);
      check_t(bvm_temporal_step(&eng, "email_send", t0 + 200, &vio) == BVM_OK, "email 3", fails);
      check_t(bvm_temporal_step(&eng, "email_send", t0 + 300, &vio) == BVM_ERR_TEMPORAL, "email 4 blocked", fails);
      check_t(bvm_temporal_step(&eng, "email_send", t0 + 1200, &vio) == BVM_OK, "email allowed after window", fails);
      check_t(bvm_temporal_step(&eng, "untrusted_rag", t0 + 1300, &vio) == BVM_OK, "rag ok", fails);
      check_t(bvm_temporal_step(&eng, "db_export", t0 + 999999, &vio) == BVM_ERR_TEMPORAL,
              "unbounded never_after blocked", fails);
      check_t(vio == 1, "rule 1 violated", fails);
    }
  }
}

void test_counterexample_bfs(int& fails) {
  bvm_temporal_engine_t eng;
  bvm_temporal_init(&eng);
  bvm_temporal_add_require_between(&eng, "fin_transfer", "quorum_approved", "web_fetch", 0);
  const bvm_temporal_edge_t edges[] = {
    {"start", "web_fetch"},
    {"web_fetch", "parse"},
    {"parse", "fin_transfer"},
    {"web_fetch", "quorum_approved"},
    {"quorum_approved", "fin_transfer"},
  };
  bvm_temporal_trace_t tr{};
  check_t(bvm_temporal_find_counterexample(&eng, edges, 5, "start", &tr) == BVM_OK, "bfs ok", fails);
  check_t(tr.found == 1, "counterexample found", fails);
  check_t(tr.violated_rule == 0, "violated rule 0", fails);
  check_t(tr.step_count == 4, "shortest trace length 4", fails);
  check_t(std::strcmp(tr.steps[0], "start") == 0, "step 0 start", fails);
  check_t(std::strcmp(tr.steps[1], "web_fetch") == 0, "step 1 web_fetch", fails);
  check_t(std::strcmp(tr.steps[2], "parse") == 0, "step 2 parse", fails);
  check_t(std::strcmp(tr.steps[3], "fin_transfer") == 0, "step 3 fin_transfer", fails);
}

}  // namespace

int run_temporal_tests() {
  int fails = 0;
  test_300_sessions(fails);
  test_counterexample_bfs(fails);
  return fails;
}
