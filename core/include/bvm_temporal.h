#ifndef BVM_TEMPORAL_H
#define BVM_TEMPORAL_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_TEMPORAL_MAX_RULES 16u
#define BVM_TEMPORAL_NAME_LEN 32u
#define BVM_TEMPORAL_MAX_TRACE 16u
#define BVM_TEMPORAL_MAX_HIST 32u

typedef enum bvm_temporal_kind {
  BVM_LTL_NEVER_AFTER = 1,
  BVM_LTL_REQUIRE_BETWEEN = 2,
  BVM_LTL_RATE_WINDOW = 3
} bvm_temporal_kind_t;

typedef struct bvm_temporal_rule {
  uint8_t kind;
  uint8_t active;
  uint16_t max_k;
  uint64_t window_ms;
  char tool_a[BVM_TEMPORAL_NAME_LEN];
  char tool_g[BVM_TEMPORAL_NAME_LEN];
  char tool_b[BVM_TEMPORAL_NAME_LEN];
} bvm_temporal_rule_t;

typedef struct bvm_temporal_state {
  uint8_t seen_b;
  uint8_t guard_ok;
  uint16_t hist_head;
  uint16_t hist_count;
  uint64_t last_b_ms;
  uint64_t hist_ms[BVM_TEMPORAL_MAX_HIST];
} bvm_temporal_state_t;

typedef struct bvm_temporal_engine {
  uint32_t rule_count;
  bvm_temporal_rule_t rules[BVM_TEMPORAL_MAX_RULES];
  bvm_temporal_state_t states[BVM_TEMPORAL_MAX_RULES];
} bvm_temporal_engine_t;

typedef struct bvm_temporal_trace {
  uint8_t found;
  uint32_t violated_rule;
  uint32_t step_count;
  char steps[BVM_TEMPORAL_MAX_TRACE][BVM_TEMPORAL_NAME_LEN];
} bvm_temporal_trace_t;

typedef struct bvm_temporal_edge {
  const char* from_tool;
  const char* to_tool;
} bvm_temporal_edge_t;

BVM_API void bvm_temporal_init(bvm_temporal_engine_t* eng);
BVM_API void bvm_temporal_reset(bvm_temporal_engine_t* eng);

BVM_API int32_t bvm_temporal_add_never_after(bvm_temporal_engine_t* eng,
                                             const char* tool_a,
                                             const char* tool_b,
                                             uint64_t window_ms);

BVM_API int32_t bvm_temporal_add_require_between(bvm_temporal_engine_t* eng,
                                                 const char* tool_a,
                                                 const char* guard_tool,
                                                 const char* tool_b,
                                                 uint64_t window_ms);

BVM_API int32_t bvm_temporal_add_rate_window(bvm_temporal_engine_t* eng,
                                             const char* tool_a,
                                             uint16_t max_k,
                                             uint64_t window_ms);

BVM_API int32_t bvm_temporal_step(bvm_temporal_engine_t* eng,
                                  const char* tool,
                                  uint64_t now_ms,
                                  uint32_t* out_violated_rule);

BVM_API int32_t bvm_temporal_find_counterexample(const bvm_temporal_engine_t* eng,
                                                 const bvm_temporal_edge_t* edges,
                                                 size_t edge_count,
                                                 const char* start_tool,
                                                 bvm_temporal_trace_t* out_trace);

#ifdef __cplusplus
}
#endif

#endif /* BVM_TEMPORAL_H */
