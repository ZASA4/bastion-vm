#include "bvm_smt_prover.h"

#include <cmath>
#include <cstdio>

namespace {

void check_sm(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[smt]: %s\n", name); ++fails; }
}

bvm_smt_rule_t make_rule(uint32_t tool, uint32_t rmask, uint32_t tmask,
                         double lo, double hi, uint8_t verdict) {
  bvm_smt_rule_t r{};
  r.tool_id = tool; r.role_mask = rmask; r.taint_mask = tmask;
  r.amount_lo = lo; r.amount_hi = hi; r.lo_inclusive = 1; r.hi_inclusive = 1;
  r.verdict = verdict;
  return r;
}

}  // namespace

int run_smt_prover_tests() {
  int fails = 0;

  // 1. Reordered / refactored policy equivalence
  bvm_smt_policy_t a{}, b{};
  a.mode = BVM_SMT_DENY_OVERRIDES; a.default_verdict = BVM_SMT_DENY;
  a.rules[a.rule_count++] = make_rule(1, 0x03, BVM_SMT_WILDCARD, 0.0, 500.0, BVM_SMT_ALLOW);
  a.rules[a.rule_count++] = make_rule(2, 0x02, 0x01, 0.0, 1e9, BVM_SMT_DENY);
  b.mode = BVM_SMT_DENY_OVERRIDES; b.default_verdict = BVM_SMT_DENY;
  b.rules[b.rule_count++] = make_rule(2, 0x02, 0x01, 0.0, 1e9, BVM_SMT_DENY);
  b.rules[b.rule_count++] = make_rule(1, 0x01, BVM_SMT_WILDCARD, 0.0, 500.0, BVM_SMT_ALLOW);
  b.rules[b.rule_count++] = make_rule(1, 0x02, BVM_SMT_WILDCARD, 0.0, 500.0, BVM_SMT_ALLOW);
  bvm_smt_equiv_report_t rep{};
  check_sm(bvm_smt_check_equiv(&a, &b, &rep) == BVM_OK && rep.equivalent == 1u && rep.cells_checked > 0,
           "reordered/split policies proven equivalent", fails);

  // 2. Subtle 1-cent boundary regression (500.01 vs 500.00) emits exact counterexample
  bvm_smt_policy_t c = a;
  c.rules[0].amount_hi = 500.01;
  check_sm(bvm_smt_check_equiv(&a, &c, &rep) == BVM_OK && rep.equivalent == 0u && rep.witness.present == 1u,
           "1-cent regression detected", fails);
  check_sm(rep.witness.tool_id == 1u && rep.witness.amount > 500.0 && rep.witness.amount <= 500.01,
           "counterexample pinpoints (500.00, 500.01]", fails);
  check_sm(rep.witness.verdict_a == BVM_SMT_DENY && rep.witness.verdict_b == BVM_SMT_ALLOW,
           "counterexample verdicts exact", fails);

  // 3. Redundancy synthesis across 200 multi-dimensional policy pairs
  for (uint32_t i = 0; i < 200; ++i) {
    bvm_smt_policy_t p{};
    p.mode = BVM_SMT_DENY_OVERRIDES; p.default_verdict = BVM_SMT_DENY;
    const double cap = 100.0 + static_cast<double>(i);
    p.rules[p.rule_count++] = make_rule(i % 5 + 1, 0x07, BVM_SMT_WILDCARD, 0.0, cap, BVM_SMT_ALLOW);
    p.rules[p.rule_count++] = make_rule(i % 5 + 1, 0x03, BVM_SMT_WILDCARD, 10.0, cap - 10.0, BVM_SMT_ALLOW);
    bvm_smt_min_report_t mr{};
    check_sm(bvm_smt_find_redundant(&p, &mr) == BVM_OK && mr.redundant_count == 1u && mr.is_redundant[1] == 1u,
             "redundant subsumed rule identified", fails);
  }

  // 4. Universal non-escalation proof across Org -> Dept -> Agent
  bvm_smt_policy_t org{}, dept{}, agent{};
  org.mode = BVM_SMT_DENY_OVERRIDES; org.default_verdict = BVM_SMT_ALLOW;
  org.rules[org.rule_count++] = make_rule(9, BVM_SMT_WILDCARD, 0x02, 0.0, 1e9, BVM_SMT_DENY);
  dept.mode = BVM_SMT_DENY_OVERRIDES; dept.default_verdict = BVM_SMT_ALLOW;
  dept.rules[dept.rule_count++] = make_rule(1, BVM_SMT_WILDCARD, BVM_SMT_WILDCARD, 1000.0, 1e9, BVM_SMT_DENY);
  agent.mode = BVM_SMT_DENY_OVERRIDES; agent.default_verdict = BVM_SMT_ALLOW;
  agent.rules[agent.rule_count++] = make_rule(9, 0x01, BVM_SMT_WILDCARD, 0.0, 50.0, BVM_SMT_ALLOW);
  check_sm(bvm_smt_check_non_escalation(&org, &dept, &agent, &rep) == BVM_OK && rep.equivalent == 1u,
           "universal non-escalation proven", fails);
  return fails;
}
