#include "bvm_anomaly.h"

#include <cmath>
#include <cstdio>

namespace {

void check_an(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[anomaly]: %s\n", name); ++fails; }
}

}  // namespace

int run_anomaly_tests() {
  int fails = 0;
  bvm_anomaly_guard_t* g = bvm_anomaly_create(0.1, 4.0, 20);
  bvm_anomaly_result_t res{};

  // 500 normal baseline observations (bounded deterministic oscillation around 10 +/- 1.5)
  int false_alerts = 0;
  for (int i = 0; i < 500; ++i) {
    const double v = 10.0 + std::sin(static_cast<double>(i) * 0.37) * 1.5;
    if (bvm_anomaly_observe(g, "agent-1", BVM_METRIC_TOKEN_BURN, v, &res) != BVM_OK) {
      ++false_alerts;
    }
  }
  check_an(false_alerts == 0, "0 false alerts across 500 baseline samples", fails);

  // 10x burst/exfiltration spike trips deterministically on step 1
  int32_t st = bvm_anomaly_observe(g, "agent-1", BVM_METRIC_TOKEN_BURN, 100.0, &res);
  check_an(st == BVM_ERR_ANOMALY && res.state == BVM_ANOMALY_THROTTLE && res.z_score > 50.0,
           "10x spike triggers THROTTLE immediately", fails);

  // Moderate spike triggers ALERT
  st = bvm_anomaly_observe(g, "agent-1", BVM_METRIC_TOKEN_BURN, 15.0, &res);
  check_an(st == BVM_ERR_ANOMALY && res.state == BVM_ANOMALY_ALERT,
           "moderate spike triggers ALERT", fails);

  // Separate agent remains unaffected (tenant/agent isolation)
  check_an(bvm_anomaly_observe(g, "agent-2", BVM_METRIC_SECRET_ACCESS, 1.0, &res) == BVM_OK,
           "isolated agent unaffected", fails);

  bvm_anomaly_destroy(g);
  return fails;
}
