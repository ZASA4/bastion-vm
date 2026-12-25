#include "bvm_hierarchy.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

void check_h(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[hierarchy]: %s\n", name); ++fails; }
}

}  // namespace

int run_hierarchy_tests() {
  int fails = 0;

  // Test 50 multi-tier stacks for deny-overrides monotonic tightening.
  for (int i = 0; i < 50; ++i) {
    const std::string org = "DENY when tool == \"shell\"\nREQUIRE_APPROVAL when amount > 500\nALLOW when tool == \"read\"\n";
    const std::string dept = (i % 2 == 0)
        ? "ALLOW when tool == \"shell\"\nDENY when path_under \"/secrets\"\nALLOW when tool == \"read\"\n"
        : "DENY when tool == \"sql\"\nALLOW when tool == \"read\"\n";
    const std::string agent = "ALLOW when tool == \"shell\"\nALLOW when tool == \"read\" and amount <= 1000\n";

    bvm_program_t p_org{}, p_dept{}, p_agent{};
    check_h(bvm_compile(org.data(), org.size(), &p_org) == BVM_OK, "compile org", fails);
    check_h(bvm_compile(dept.data(), dept.size(), &p_dept) == BVM_OK, "compile dept", fails);
    check_h(bvm_compile(agent.data(), agent.size(), &p_agent) == BVM_OK, "compile agent", fails);

    bvm_hierarchy_t h;
    bvm_hierarchy_init(&h);
    bvm_hierarchy_set_tier(&h, BVM_POLICY_TIER_ORG_ROOT, &p_org);
    bvm_hierarchy_set_tier(&h, BVM_POLICY_TIER_DEPT, &p_dept);
    bvm_hierarchy_set_tier(&h, BVM_POLICY_TIER_AGENT, &p_agent);

    bvm_hierarchy_result_t res{};
    bvm_request_ctx_t shell_ctx{"shell", "admin", "/tmp/a", 0.0, 0};
    check_h(bvm_hierarchy_eval(&h, &shell_ctx, 256, &res) == BVM_OK, "eval shell", fails);
    check_h(res.effective_verdict == BVM_VERDICT_DENY, "org DENY cannot be overridden", fails);
    check_h(res.deciding_tier == BVM_POLICY_TIER_ORG_ROOT, "org decided", fails);

    bvm_request_ctx_t appr_ctx{"read", "dev", "/ws/a", 800.0, 0};
    check_h(bvm_hierarchy_eval(&h, &appr_ctx, 256, &res) == BVM_OK, "eval amount", fails);
    check_h(res.effective_verdict == BVM_VERDICT_REQUIRE_APPROVAL, "org APPROVAL kept", fails);

    bvm_request_ctx_t read_ctx{"read", "dev", "/ws/a", 10.0, 0};
    check_h(bvm_hierarchy_eval(&h, &read_ctx, 256, &res) == BVM_OK, "eval read", fails);
    check_h(res.effective_verdict == BVM_VERDICT_ALLOW, "clean read allowed", fails);
  }

  // Static escalation guard: child trying to allow org-denied tool must be caught.
  const char* org_dsl = "DENY when tool == \"shell\"\nALLOW when tool == \"read\"\n";
  const char* bad_child = "ALLOW when tool == \"shell\"\nALLOW when tool == \"read\"\n";
  const char* good_child = "DENY when tool == \"shell\"\nDENY when tool == \"exec\"\nALLOW when tool == \"read\"\n";
  bvm_diff_proof_t proof{};
  check_h(bvm_hierarchy_verify_monotonic(org_dsl, std::strlen(org_dsl),
                                         bad_child, std::strlen(bad_child), &proof) == BVM_ERR_CONFLICT,
          "static escalation caught", fails);
  check_h(proof.counterexample.present == 1, "counterexample emitted", fails);
  check_h(bvm_hierarchy_verify_monotonic(org_dsl, std::strlen(org_dsl),
                                         good_child, std::strlen(good_child), &proof) == BVM_OK,
          "monotonic tightening approved", fails);
  return fails;
}
