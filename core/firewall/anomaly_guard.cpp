#include "bvm_anomaly.h"

#include <cmath>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>

struct MetricStats {
  uint64_t count = 0;
  double mean = 0.0;
  double m2 = 0.0;
  double ewma = 0.0;
  double ewma_var = 0.0;
};

struct bvm_anomaly_guard {
  mutable std::mutex mu;
  double alpha = 0.1;
  double z_threshold = 4.0;
  uint32_t warmup = 20;
  std::unordered_map<std::string, MetricStats> stats;
};

extern "C" {

BVM_API bvm_anomaly_guard_t* bvm_anomaly_create(double alpha,
                                                double z_threshold,
                                                uint32_t warmup_samples) {
  auto* g = new bvm_anomaly_guard();
  g->alpha = (alpha > 0.0 && alpha <= 1.0) ? alpha : 0.1;
  g->z_threshold = z_threshold > 0.5 ? z_threshold : 4.0;
  g->warmup = warmup_samples > 0 ? warmup_samples : 20u;
  return g;
}

BVM_API void bvm_anomaly_destroy(bvm_anomaly_guard_t* guard) {
  delete guard;
}

BVM_API int32_t bvm_anomaly_observe(bvm_anomaly_guard_t* guard,
                                    const char* agent_id,
                                    uint32_t metric,
                                    double value,
                                    bvm_anomaly_result_t* out) {
  if (guard == nullptr || agent_id == nullptr || out == nullptr ||
      metric > BVM_METRIC_SECRET_ACCESS || !std::isfinite(value)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::memset(out, 0, sizeof(*out));
  const std::string key = std::string(agent_id) + "#" + std::to_string(metric);
  std::lock_guard<std::mutex> lk(guard->mu);
  MetricStats& st = guard->stats[key];

  // Score incoming sample against prior baseline before updating state.
  if (st.count >= guard->warmup) {
    const double wvar = (st.count > 1) ? (st.m2 / static_cast<double>(st.count - 1)) : 0.0;
    const double base_std = std::sqrt(wvar > st.ewma_var ? wvar : st.ewma_var);
    const double denom = base_std > 1e-6 ? base_std : 1e-6;
    const double z = (value - st.mean) / denom;
    out->z_score = z;
    out->mean = st.mean;
    out->stddev = base_std;
    const double az = std::fabs(z);
    if (az >= guard->z_threshold * 1.5) {
      out->state = BVM_ANOMALY_THROTTLE;
      return BVM_ERR_ANOMALY;  // do not poison baseline with extreme spike
    }
    if (az >= guard->z_threshold) {
      out->state = BVM_ANOMALY_ALERT;
      return BVM_ERR_ANOMALY;
    }
  }

  // Welford online mean/variance + EWMA update
  ++st.count;
  const double delta = value - st.mean;
  st.mean += delta / static_cast<double>(st.count);
  const double delta2 = value - st.mean;
  st.m2 += delta * delta2;
  if (st.count == 1) {
    st.ewma = value;
    st.ewma_var = 0.0;
  } else {
    const double diff = value - st.ewma;
    st.ewma += guard->alpha * diff;
    st.ewma_var = (1.0 - guard->alpha) * (st.ewma_var + guard->alpha * diff * diff);
  }
  out->state = BVM_ANOMALY_OK;
  out->mean = st.mean;
  out->stddev = (st.count > 1) ? std::sqrt(st.m2 / static_cast<double>(st.count - 1)) : 0.0;
  return BVM_OK;
}

}  // extern "C"
