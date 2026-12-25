#ifndef BVM_BUDGET_H
#define BVM_BUDGET_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_route_target {
  BVM_ROUTE_LOCAL_OLLAMA = 0,
  BVM_ROUTE_CLOUD_STANDARD = 1,
  BVM_ROUTE_CLOUD_FRONTIER = 2
} bvm_route_target_t;

typedef struct bvm_budget_policy {
  double max_usd;
  uint64_t max_tokens;
  uint32_t max_req_per_window;
  uint64_t window_sec;
} bvm_budget_policy_t;

typedef struct bvm_budget_engine bvm_budget_engine_t;

BVM_API bvm_budget_engine_t* bvm_budget_create(void);
BVM_API void bvm_budget_destroy(bvm_budget_engine_t* eng);

BVM_API int32_t bvm_budget_configure_tenant(bvm_budget_engine_t* eng,
                                            const char* tenant_id,
                                            const bvm_budget_policy_t* policy);

BVM_API int32_t bvm_budget_check_and_charge(bvm_budget_engine_t* eng,
                                            const char* tenant_id,
                                            uint64_t now_sec,
                                            uint64_t tokens,
                                            double usd_cost,
                                            const char* call_signature);

BVM_API int32_t bvm_budget_get_spend(const bvm_budget_engine_t* eng,
                                     const char* tenant_id,
                                     double* out_usd,
                                     uint64_t* out_tokens);

BVM_API uint8_t bvm_route_complexity(size_t prompt_bytes,
                                     uint32_t taint_level,
                                     int requires_tools);

#ifdef __cplusplus
}
#endif

#endif /* BVM_BUDGET_H */
