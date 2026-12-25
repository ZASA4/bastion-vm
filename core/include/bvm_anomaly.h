#ifndef BVM_ANOMALY_H
#define BVM_ANOMALY_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_anomaly_metric {
  BVM_METRIC_TOOL_VELOCITY = 0,
  BVM_METRIC_TOKEN_BURN = 1,
  BVM_METRIC_SECRET_ACCESS = 2
} bvm_anomaly_metric_t;

typedef enum bvm_anomaly_state {
  BVM_ANOMALY_OK = 0,
  BVM_ANOMALY_ALERT = 1,
  BVM_ANOMALY_THROTTLE = 2
} bvm_anomaly_state_t;

typedef struct bvm_anomaly_result {
  uint8_t state;
  uint8_t reserved[7];
  double z_score;
  double mean;
  double stddev;
} bvm_anomaly_result_t;

typedef struct bvm_anomaly_guard bvm_anomaly_guard_t;

BVM_API bvm_anomaly_guard_t* bvm_anomaly_create(double alpha,
                                                double z_threshold,
                                                uint32_t warmup_samples);
BVM_API void bvm_anomaly_destroy(bvm_anomaly_guard_t* guard);

BVM_API int32_t bvm_anomaly_observe(bvm_anomaly_guard_t* guard,
                                    const char* agent_id,
                                    uint32_t metric,
                                    double value,
                                    bvm_anomaly_result_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_ANOMALY_H */
