#include "bvm_mcp_pin.h"
#include "bvm_crypto.h"
#include "bvm_i18n_guard.h"
#include "bvm_injection.h"

#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct bvm_mcp_pin_guard {
  mutable std::mutex mu;
  uint8_t trusted_pk[32]{};
  bool has_pk = false;
  bool tripped = false;
  std::unordered_map<std::string, std::string> pinned_hashes;  // tool_name -> 32B raw SHA-256
  std::vector<std::string> resource_prefixes;
};

namespace {

bool is_poisoned(const char* text) {
  if (!text || text[0] == '\0') return false;
  const size_t n = std::strlen(text);
  bvm_inj_result_t ir{};
  bvm_injection_scan(text, n, &ir);
  if (ir.action == BVM_INJ_BLOCK) return true;
  bvm_i18n_result_t hr{};
  bvm_i18n_scan(text, n, &hr);
  return hr.blocked != 0u;
}

}  // namespace

extern "C" {

BVM_API bvm_mcp_pin_guard_t* bvm_mcp_pin_create(const uint8_t trusted_pk[32]) {
  auto* g = new bvm_mcp_pin_guard();
  if (trusted_pk) { std::memcpy(g->trusted_pk, trusted_pk, 32); g->has_pk = true; }
  return g;
}

BVM_API void bvm_mcp_pin_destroy(bvm_mcp_pin_guard_t* g) { delete g; }

BVM_API int32_t bvm_mcp_tool_digest(const bvm_mcp_tool_def_t* def, uint8_t out_hash[32]) {
  if (!def || !def->tool_name || !def->description || !def->input_schema_json || !out_hash) {
    return BVM_ERR_INVALID_ARG;
  }
  std::string canon;
  canon.reserve(std::strlen(def->tool_name) + std::strlen(def->description) + std::strlen(def->input_schema_json) + 16u);
  canon.assign("BVM_MCP_TOOL_V1", 15);
  canon.push_back('\0');
  canon += def->tool_name;
  canon.push_back('\0');
  canon += def->description;
  canon.push_back('\0');
  canon += def->input_schema_json;
  return bvm_sha256(reinterpret_cast<const uint8_t*>(canon.data()), canon.size(), out_hash);
}

BVM_API int32_t bvm_mcp_pin_register(bvm_mcp_pin_guard_t* g,
                                     const bvm_mcp_tool_def_t* def,
                                     const uint8_t manifest_sig[64]) {
  if (!g || !def || !def->tool_name || !def->description || !def->input_schema_json) {
    return BVM_ERR_INVALID_ARG;
  }
  // Registration-time Tool-Description Poisoning defense
  if (is_poisoned(def->description) || is_poisoned(def->input_schema_json)) {
    return BVM_ERR_INJECTION;
  }
  uint8_t digest[32]{};
  const int32_t rc = bvm_mcp_tool_digest(def, digest);
  if (rc != BVM_OK) return rc;

  std::lock_guard<std::mutex> lk(g->mu);
  if (g->has_pk) {
    if (!manifest_sig) return BVM_ERR_AUTH_FAIL;
    if (bvm_ed25519_verify(digest, 32, g->trusted_pk, manifest_sig) != BVM_OK) {
      return BVM_ERR_AUTH_FAIL;
    }
  }
  g->pinned_hashes[def->tool_name] = std::string(reinterpret_cast<const char*>(digest), 32);
  return BVM_OK;
}

BVM_API int32_t bvm_mcp_pin_verify_call(bvm_mcp_pin_guard_t* g, const bvm_mcp_tool_def_t* def) {
  if (!g || !def || !def->tool_name) return BVM_ERR_INVALID_ARG;
  uint8_t digest[32]{};
  const int32_t rc = bvm_mcp_tool_digest(def, digest);
  if (rc != BVM_OK) return rc;

  std::lock_guard<std::mutex> lk(g->mu);
  if (g->tripped) return BVM_ERR_MCP_RUGPULL;
  auto it = g->pinned_hashes.find(def->tool_name);
  if (it == g->pinned_hashes.end()) return BVM_ERR_NOT_FOUND;
  if (!bvm_ct_equal(reinterpret_cast<const uint8_t*>(it->second.data()), digest, 32)) {
    g->tripped = true;
    return BVM_ERR_MCP_RUGPULL;
  }
  return BVM_OK;
}

BVM_API int32_t bvm_mcp_allow_resource_prefix(bvm_mcp_pin_guard_t* g, const char* prefix) {
  if (!g || !prefix || prefix[0] == '\0') return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(g->mu);
  g->resource_prefixes.emplace_back(prefix);
  return BVM_OK;
}

BVM_API int32_t bvm_mcp_check_method(bvm_mcp_pin_guard_t* g, const char* method,
                                     const char* target, size_t target_len) {
  if (!g || !method || (target_len > 0 && !target)) return BVM_ERR_INVALID_ARG;
  const std::string m(method);
  const std::string t(target ? target : "", target_len);
  std::lock_guard<std::mutex> lk(g->mu);
  if (g->tripped) return BVM_ERR_MCP_RUGPULL;

  if (m == "resources/read") {
    if (t.find("..") != std::string::npos) return BVM_ERR_PATH_JAIL;
    for (const auto& pfx : g->resource_prefixes) {
      if (t.size() >= pfx.size() && std::memcmp(t.data(), pfx.data(), pfx.size()) == 0) {
        return BVM_OK;
      }
    }
    return BVM_ERR_PATH_JAIL;
  }
  if (m == "prompts/get" || m == "sampling/createMessage") {
    if (is_poisoned(t.c_str())) return BVM_ERR_INJECTION;
    return BVM_OK;
  }
  if (m == "tools/call") return BVM_OK;
  return BVM_ERR_POLICY_DENY;
}

BVM_API int bvm_mcp_is_tripped(const bvm_mcp_pin_guard_t* g) {
  if (!g) return 1;
  std::lock_guard<std::mutex> lk(g->mu);
  return g->tripped ? 1 : 0;
}

}  // extern "C"
