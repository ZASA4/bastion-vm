#include "bvm_prover.h"

#include <cstdio>
#include <cstring>

namespace {

void check_p(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[prover]: %s\n", name); ++fails; }
}

}  // namespace

int run_prover_tests() {
  int fails = 0;

  // 1. Contradictory overlap + shadowed rule
  const char* conflict_dsl =
    "ALLOW when tool == \"sql\" and role == \"analyst\"\n"
    "DENY when tool == \"sql\" and role == \"analyst\"\n";
  bvm_proof_report_t rep{};
  check_p(bvm_prover_analyze_dsl(conflict_dsl, std::strlen(conflict_dsl), &rep) == BVM_OK,
          "analyze conflict ok", fails);
  check_p(rep.conflict_count >= 1, "conflict detected", fails);
  check_p(rep.shadowed_count == 1 && rep.first_shadowed == 1, "shadowed rule 1 detected", fails);
  check_p(rep.conflict_witness.present == 1 &&
          std::strcmp(rep.conflict_witness.tool, "sql") == 0,
          "conflict counterexample exact", fails);

  // 2. Clean disjoint policy -> 0 conflicts, 0 shadowed
  const char* clean_dsl =
    "ALLOW when tool == \"read\" and path_under \"/workspace\"\n"
    "DENY when tool == \"shell\"\n";
  check_p(bvm_prover_analyze_dsl(clean_dsl, std::strlen(clean_dsl), &rep) == BVM_OK,
          "analyze clean ok", fails);
  check_p(rep.conflict_count == 0 && rep.shadowed_count == 0, "clean has 0 conflicts/shadows", fails);

  // 3. Policy-Diff: strictly more restrictive
  const char* pol_a = "ALLOW when tool == \"wire\" and amount <= 1000\n";
  const char* pol_tight = "ALLOW when tool == \"wire\" and amount <= 500\n";
  const char* pol_wide = "ALLOW when tool == \"wire\" and amount <= 2000\n";
  bvm_diff_proof_t dp{};
  check_p(bvm_prover_diff_dsl(pol_a, std::strlen(pol_a), pol_tight, std::strlen(pol_tight), &dp) == BVM_OK,
          "diff tight ok", fails);
  check_p(dp.relation == BVM_DIFF_MORE_RESTRICTIVE && dp.widened_count == 0 && dp.tightened_count > 0,
          "diff proves more restrictive", fails);

  // 4. Policy-Diff: equivalent
  check_p(bvm_prover_diff_dsl(pol_a, std::strlen(pol_a), pol_a, std::strlen(pol_a), &dp) == BVM_OK,
          "diff eq ok", fails);
  check_p(dp.relation == BVM_DIFF_EQUIVALENT, "diff proves equivalent", fails);

  // 5. Policy-Diff: widens attack surface with exact counterexample
  check_p(bvm_prover_diff_dsl(pol_a, std::strlen(pol_a), pol_wide, std::strlen(pol_wide), &dp) == BVM_OK,
          "diff wide ok", fails);
  check_p(dp.relation == BVM_DIFF_WIDENS_SURFACE && dp.counterexample.present == 1 &&
          dp.counterexample.verdict_a == BVM_VERDICT_DENY &&
          dp.counterexample.verdict_b == BVM_VERDICT_ALLOW &&
          dp.counterexample.amount > 1000.0 && dp.counterexample.amount <= 2000.0,
          "diff proves widening with exact counterexample", fails);

  return fails;
}
