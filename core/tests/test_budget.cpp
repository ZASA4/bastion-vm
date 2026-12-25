#include "bvm_budget.h"

#include <atomic>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

namespace {

void check_bg(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[budget]: %s\n", name); ++fails; }
}

}  // namespace

int run_budget_tests() {
  int fails = 0;
  bvm_budget_engine_t* eng = bvm_budget_create();

  // 16 concurrent tenants each capped at $1.00 (50 calls * $0.05 = $2.50 attempted -> max 20 succeed)
  for (int t = 0; t < 16; ++t) {
    const std::string tid = "tenant-" + std::to_string(t);
    bvm_budget_policy_t pol{1.00, 100000, 1000, 60};
    check_bg(bvm_budget_configure_tenant(eng, tid.c_str(), &pol) == BVM_OK, "configure tenant", fails);
  }
  std::vector<std::thread> threads;
  std::atomic<int> overspend{0};
  for (int t = 0; t < 16; ++t) {
    threads.emplace_back([&, t]() {
      const std::string tid = "tenant-" + std::to_string(t);
      for (int i = 0; i < 50; ++i) {
        const std::string sig = "call_" + std::to_string(i);
        bvm_budget_check_and_charge(eng, tid.c_str(), 100 + static_cast<uint64_t>(i), 100, 0.05, sig.c_str());
      }
      double usd = 0.0;
      bvm_budget_get_spend(eng, tid.c_str(), &usd, nullptr);
      if (usd > 1.000001) overspend.fetch_add(1, std::memory_order_relaxed);
    });
  }
  for (auto& th : threads) th.join();
  check_bg(overspend.load() == 0, "0 overspend across 16 concurrent tenants", fails);

  // Rate-limit check
  bvm_budget_policy_t rpol{100.0, 100000, 3, 60};
  bvm_budget_configure_tenant(eng, "rl-tenant", &rpol);
  check_bg(bvm_budget_check_and_charge(eng, "rl-tenant", 1000, 10, 0.01, "r1") == BVM_OK, "rl 1", fails);
  check_bg(bvm_budget_check_and_charge(eng, "rl-tenant", 1001, 10, 0.01, "r2") == BVM_OK, "rl 2", fails);
  check_bg(bvm_budget_check_and_charge(eng, "rl-tenant", 1002, 10, 0.01, "r3") == BVM_OK, "rl 3", fails);
  check_bg(bvm_budget_check_and_charge(eng, "rl-tenant", 1003, 10, 0.01, "r4") == BVM_ERR_RATE_LIMIT,
           "rl 4 blocked", fails);
  check_bg(bvm_budget_check_and_charge(eng, "rl-tenant", 1061, 10, 0.01, "r5") == BVM_OK,
           "rl window slides", fails);

  // Cyclic loop detector A->B->A->B
  bvm_budget_policy_t lpol{100.0, 100000, 100, 60};
  bvm_budget_configure_tenant(eng, "loop-tenant", &lpol);
  check_bg(bvm_budget_check_and_charge(eng, "loop-tenant", 1, 1, 0.01, "A") == BVM_OK, "loop A1", fails);
  check_bg(bvm_budget_check_and_charge(eng, "loop-tenant", 2, 1, 0.01, "B") == BVM_OK, "loop B1", fails);
  check_bg(bvm_budget_check_and_charge(eng, "loop-tenant", 3, 1, 0.01, "A") == BVM_OK, "loop A2", fails);
  check_bg(bvm_budget_check_and_charge(eng, "loop-tenant", 4, 1, 0.01, "B") == BVM_ERR_LOOP_DETECTED,
           "loop A->B->A->B tripped", fails);

  // Hybrid router
  check_bg(bvm_route_complexity(256, 3, 1) == BVM_ROUTE_LOCAL_OLLAMA, "secret routes local", fails);
  check_bg(bvm_route_complexity(256, 0, 0) == BVM_ROUTE_LOCAL_OLLAMA, "simple routes local", fails);
  check_bg(bvm_route_complexity(16384, 0, 1) == BVM_ROUTE_CLOUD_FRONTIER, "complex routes frontier", fails);

  bvm_budget_destroy(eng);
  return fails;
}
