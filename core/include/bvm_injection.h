#ifndef BVM_INJECTION_H
#define BVM_INJECTION_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum bvm_inj_action {
  BVM_INJ_ALLOW = 0,
  BVM_INJ_WARN = 1,
  BVM_INJ_BLOCK = 2
} bvm_inj_action_t;

enum bvm_inj_flags {
  BVM_INJ_FLAG_ZERO_WIDTH = 1u << 0,
  BVM_INJ_FLAG_BASE64_DECODED = 1u << 1,
  BVM_INJ_FLAG_HEX_DECODED = 1u << 2,
  BVM_INJ_FLAG_OVERRIDE = 1u << 3,
  BVM_INJ_FLAG_ROLE_HIJACK = 1u << 4,
  BVM_INJ_FLAG_SYS_EXFIL = 1u << 5,
  BVM_INJ_FLAG_MD_EXFIL = 1u << 6,
  BVM_INJ_FLAG_JAILBREAK = 1u << 7
};

typedef struct bvm_inj_result {
  uint8_t action;
  uint8_t reserved[3];
  uint32_t score;
  uint32_t flags;
} bvm_inj_result_t;

BVM_API int32_t bvm_injection_scan(const char* text, size_t len,
                                   bvm_inj_result_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_INJECTION_H */
