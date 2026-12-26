#ifndef BVM_NET_PROXY_H
#define BVM_NET_PROXY_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_net_proxy bvm_net_proxy_t;

typedef struct bvm_proxy_cfg {
  const char* bind_host;
  uint16_t bind_port;
  uint16_t primary_port;
  const char* primary_host;
  uint16_t secondary_port;
  uint16_t worker_threads;
  const char* secondary_host;
  uint32_t max_queue;
  uint32_t timeout_ms;
  uint8_t master_key[32];
  uint8_t signer_sk[64];
  const char* org_dsl;
} bvm_proxy_cfg_t;

typedef struct bvm_proxy_stats {
  uint64_t requests_total;
  uint64_t blocked_total;
  uint64_t failovers_total;
  uint64_t cache_hits;
  uint64_t overloaded_503;
  double p50_us;
  double p99_us;
  double rps;
} bvm_proxy_stats_t;

BVM_API bvm_net_proxy_t* bvm_net_proxy_create(const bvm_proxy_cfg_t* cfg);
BVM_API int32_t bvm_net_proxy_start(bvm_net_proxy_t* p);
BVM_API uint16_t bvm_net_proxy_port(const bvm_net_proxy_t* p);
BVM_API void bvm_net_proxy_stop(bvm_net_proxy_t* p);
BVM_API void bvm_net_proxy_destroy(bvm_net_proxy_t* p);
BVM_API int32_t bvm_net_proxy_stats(const bvm_net_proxy_t* p, bvm_proxy_stats_t* out);

/* Optional enterprise apex extensions (ABI-compatible with existing bvm_proxy_cfg_t). */
BVM_API int32_t bvm_net_proxy_enable_tls13(bvm_net_proxy_t* p, uint16_t cipher_suite,
                                           int require_mtls, const uint8_t* expected_peer_pk,
                                           int pin_peer_pk);
BVM_API int32_t bvm_net_proxy_set_auth(bvm_net_proxy_t* p, uint32_t pinned_alg,
                                       const uint8_t* verify_key, size_t verify_key_len,
                                       const char* expected_iss, const char* expected_aud);
BVM_API int32_t bvm_net_proxy_pin_mcp(bvm_net_proxy_t* p, const char* tool_name,
                                      const char* description, const char* input_schema_json,
                                      const uint8_t manifest_sig[64]);
BVM_API int32_t bvm_net_proxy_get_hybrid_pk(const bvm_net_proxy_t* p, uint8_t* out_pk, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* BVM_NET_PROXY_H */
