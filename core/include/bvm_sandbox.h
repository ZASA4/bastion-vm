#ifndef BVM_SANDBOX_H
#define BVM_SANDBOX_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_sandbox_cfg {
  const char* cwd;
  uint32_t timeout_ms;
  uint32_t cpu_limit_sec;
  uint64_t fsize_limit_bytes;
} bvm_sandbox_cfg_t;

typedef struct bvm_sandbox_result {
  int32_t exit_code;
  uint8_t timed_out;
  uint8_t reserved[3];
  size_t stdout_len;
} bvm_sandbox_result_t;

BVM_API int32_t bvm_sandbox_run(const char* const argv[],
                                const bvm_sandbox_cfg_t* cfg,
                                char* stdout_buf,
                                size_t stdout_cap,
                                bvm_sandbox_result_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_SANDBOX_H */
