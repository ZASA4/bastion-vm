#ifndef BVM_DLP_H
#define BVM_DLP_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

enum bvm_dlp_flags {
  BVM_DLP_NONE          = 0u,
  BVM_DLP_SOURCE_CODE   = 1u << 0,
  BVM_DLP_HIGH_ENTROPY  = 1u << 1,
  BVM_DLP_SQL_DANGEROUS = 1u << 2,
  BVM_DLP_FINANCIAL     = 1u << 3
};

typedef struct bvm_dlp_result {
  uint32_t flags;
  uint32_t blocked;
  double max_entropy;
  uint32_t match_count;
  char category[32];
} bvm_dlp_result_t;

BVM_API double bvm_dlp_shannon_entropy(const char* token, size_t len);
BVM_API int32_t bvm_dlp_classify(const char* text, size_t len,
                                 double entropy_threshold,
                                 bvm_dlp_result_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_DLP_H */
