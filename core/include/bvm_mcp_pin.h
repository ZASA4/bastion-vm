#ifndef BVM_MCP_PIN_H
#define BVM_MCP_PIN_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_mcp_tool_def_s {
  const char* tool_name;
  const char* description;
  const char* input_schema_json;
} bvm_mcp_tool_def_t;

typedef struct bvm_mcp_pin_guard bvm_mcp_pin_guard_t;

BVM_API bvm_mcp_pin_guard_t* bvm_mcp_pin_create(const uint8_t trusted_pk[32]);
BVM_API void bvm_mcp_pin_destroy(bvm_mcp_pin_guard_t* g);

/* Compute canonical SHA-256 digest over (tool_name || 0x00 || description || 0x00 || schema). */
BVM_API int32_t bvm_mcp_tool_digest(const bvm_mcp_tool_def_t* def, uint8_t out_hash[32]);

/* Pin tool definition after passing InjectionGuard + I18nHomoglyph + Ed25519 signature check. */
BVM_API int32_t bvm_mcp_pin_register(bvm_mcp_pin_guard_t* g,
                                     const bvm_mcp_tool_def_t* def,
                                     const uint8_t manifest_sig[64]);

/* Verify mid-session tool definition matches pinned digest; trips BVM_ERR_MCP_RUGPULL on 1B diff. */
BVM_API int32_t bvm_mcp_pin_verify_call(bvm_mcp_pin_guard_t* g,
                                        const bvm_mcp_tool_def_t* def);

/* Allowlist URI prefix for MCP resources/read. */
BVM_API int32_t bvm_mcp_allow_resource_prefix(bvm_mcp_pin_guard_t* g, const char* prefix);

/* Validate MCP method (tools/call, resources/read, prompts/get, sampling/createMessage). */
BVM_API int32_t bvm_mcp_check_method(bvm_mcp_pin_guard_t* g,
                                     const char* method,
                                     const char* target_uri_or_prompt,
                                     size_t target_len);

BVM_API int bvm_mcp_is_tripped(const bvm_mcp_pin_guard_t* g);

#ifdef __cplusplus
}
#endif

#endif /* BVM_MCP_PIN_H */
