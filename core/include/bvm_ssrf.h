#ifndef BVM_SSRF_H
#define BVM_SSRF_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_SSRF_MAX_DOMAINS 16u
#define BVM_SSRF_DOMAIN_LEN 64u

typedef struct bvm_ssrf_policy {
  uint8_t require_https;
  uint8_t allowlist_mode;
  uint8_t deny_count;
  uint8_t allow_count;
  char deny_domains[BVM_SSRF_MAX_DOMAINS][BVM_SSRF_DOMAIN_LEN];
  char allow_domains[BVM_SSRF_MAX_DOMAINS][BVM_SSRF_DOMAIN_LEN];
} bvm_ssrf_policy_t;

BVM_API void bvm_ssrf_policy_init(bvm_ssrf_policy_t* pol, int require_https);

BVM_API int32_t bvm_ssrf_add_deny_domain(bvm_ssrf_policy_t* pol, const char* pattern);
BVM_API int32_t bvm_ssrf_add_allow_domain(bvm_ssrf_policy_t* pol, const char* pattern);

BVM_API int32_t bvm_ssrf_check(const bvm_ssrf_policy_t* pol,
                               const char* url, size_t url_len);

#ifdef __cplusplus
}
#endif

#endif /* BVM_SSRF_H */
