#include "net/proxy_internal.hpp"
#include "bvm_auth.h"

#include <cstring>

extern "C" {

BVM_API int32_t bvm_net_proxy_enable_tls13(bvm_net_proxy_t* p, uint16_t cipher_suite,
                                           int require_mtls, const uint8_t* expected_peer_pk,
                                           int pin_peer_pk) {
  if (p == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(&p->tls_cfg, 0, sizeof(p->tls_cfg));
  p->tls_cfg.cipher_suite = cipher_suite ? cipher_suite : BVM_TLS13_SUITE_AES256_GCM_SHA256;
  p->tls_cfg.require_mtls = require_mtls;
  std::memcpy(p->tls_cfg.local_ed_sk, p->signer_sk, 64);
  std::memcpy(p->tls_cfg.local_ed_pk, p->signer_pk, 32);
  if (expected_peer_pk != nullptr && pin_peer_pk) {
    std::memcpy(p->tls_cfg.expected_peer_pk, expected_peer_pk, 32);
    p->tls_cfg.pin_peer_pk = 1;
  }
  p->tls13_enabled = true;
  return BVM_OK;
}

BVM_API int32_t bvm_net_proxy_set_auth(bvm_net_proxy_t* p, uint32_t pinned_alg,
                                       const uint8_t* verify_key, size_t verify_key_len,
                                       const char* expected_iss, const char* expected_aud) {
  if (p == nullptr || verify_key == nullptr || verify_key_len == 0) return BVM_ERR_INVALID_ARG;
  if (pinned_alg != BVM_AUTH_ALG_HS256 && pinned_alg != BVM_AUTH_ALG_EDDSA) return BVM_ERR_INVALID_ARG;
  p->auth_alg = pinned_alg;
  p->auth_key.assign(verify_key, verify_key + verify_key_len);
  p->auth_iss = expected_iss ? expected_iss : "";
  p->auth_aud = expected_aud ? expected_aud : "";
  p->auth_enabled = true;
  return BVM_OK;
}

BVM_API int32_t bvm_net_proxy_pin_mcp(bvm_net_proxy_t* p, const char* tool_name,
                                      const char* description, const char* input_schema_json,
                                      const uint8_t manifest_sig[64]) {
  if (p == nullptr || p->mcp_guard == nullptr || tool_name == nullptr || manifest_sig == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  bvm_mcp_tool_def_t def{tool_name, description ? description : "",
                         input_schema_json ? input_schema_json : "{}"};
  std::lock_guard<std::mutex> lk(p->state_mu);
  return bvm_mcp_pin_register(p->mcp_guard, &def, manifest_sig);
}

BVM_API int32_t bvm_net_proxy_get_hybrid_pk(const bvm_net_proxy_t* p, uint8_t* out_pk, size_t cap) {
  if (p == nullptr || out_pk == nullptr || cap < BVM_HYBRID_SIG_PK_BYTES) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memcpy(out_pk, p->hybrid_pk, BVM_HYBRID_SIG_PK_BYTES);
  return BVM_OK;
}

}  // extern "C"
