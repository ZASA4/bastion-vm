#include "bvm_caps.h"
#include "bvm_crypto.h"

#include <cstring>
#include <string>

namespace {

void serialize_caveat(const bvm_cap_caveat_t& c, uint8_t out[272]) {
  std::memset(out, 0, 272);
  std::memcpy(out + 0, c.agent_id, 32);
  std::memcpy(out + 32, c.allowed_tools, 128);
  std::memcpy(out + 160, c.path_prefix, 96);
  std::memcpy(out + 256, &c.max_usd, 8);
  for (int i = 0; i < 8; ++i) {
    out[264 + i] = static_cast<uint8_t>((c.expiry_epoch >> (i * 8)) & 0xffu);
  }
  // Fold no_network into a trailing byte using a separate HMAC domain.
}

void hash_caveat_mac(const uint8_t prev_key[32], const bvm_cap_caveat_t& c,
                     uint8_t out[32]) {
  uint8_t buf[273]{};
  serialize_caveat(c, buf);
  buf[272] = c.no_network ? 1u : 0u;
  bvm_hmac_sha256(prev_key, 32, buf, sizeof(buf), out);
}

bool tool_in_list(const char* list, const char* tool) {
  if (list == nullptr || tool == nullptr) return false;
  if (std::strcmp(list, "*") == 0) return true;
  const size_t tlen = std::strlen(tool);
  if (tlen == 0) return false;
  const char* p = list;
  while (*p != '\0') {
    while (*p == ' ' || *p == ',') ++p;
    const char* s = p;
    while (*p != '\0' && *p != ',') ++p;
    size_t n = static_cast<size_t>(p - s);
    while (n > 0 && s[n - 1] == ' ') --n;
    if (n == tlen && std::memcmp(s, tool, tlen) == 0) return true;
  }
  return false;
}

bool tools_subset(const char* parent_list, const char* child_list) {
  if (std::strcmp(parent_list, "*") == 0) return true;
  if (std::strcmp(child_list, "*") == 0) return false;
  const char* p = child_list;
  while (*p != '\0') {
    while (*p == ' ' || *p == ',') ++p;
    const char* s = p;
    while (*p != '\0' && *p != ',') ++p;
    size_t n = static_cast<size_t>(p - s);
    while (n > 0 && s[n - 1] == ' ') --n;
    if (n == 0) continue;
    std::string tok(s, n);
    if (!tool_in_list(parent_list, tok.c_str())) return false;
  }
  return true;
}

bool path_prefix_ok(const char* prefix, const char* path) {
  if (prefix == nullptr || prefix[0] == '\0') return true;
  if (path == nullptr) return false;
  const size_t plen = std::strlen(prefix);
  const size_t len = std::strlen(path);
  if (len < plen) return false;
  if (std::memcmp(prefix, path, plen) != 0) return false;
  return len == plen || path[plen] == '/' || prefix[plen - 1] == '/';
}

bool is_narrowing(const bvm_cap_caveat_t& prev, const bvm_cap_caveat_t& next) {
  if (next.max_usd < 0.0 || next.max_usd > prev.max_usd) return false;
  if (next.expiry_epoch > prev.expiry_epoch) return false;
  if (prev.no_network && !next.no_network) return false;
  if (!tools_subset(prev.allowed_tools, next.allowed_tools)) return false;
  if (prev.path_prefix[0] != '\0' && !path_prefix_ok(prev.path_prefix, next.path_prefix)) {
    return false;
  }
  return true;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_cap_mint(const bvm_cap_caveat_t* root_caveat,
                             const uint8_t root_key[32],
                             const uint8_t issuer_sk[64],
                             bvm_cap_token_t* out) {
  if (root_caveat == nullptr || root_key == nullptr || issuer_sk == nullptr || out == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  if (root_caveat->max_usd < 0.0) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  out->magic = BVM_CAP_MAGIC;
  out->caveat_count = 1;
  out->caveats[0] = *root_caveat;
  hash_caveat_mac(root_key, *root_caveat, out->root_mac);
  std::memcpy(out->chain_mac, out->root_mac, 32);
  return bvm_ed25519_sign(out->root_mac, 32, issuer_sk, out->root_sig);
}

BVM_API int32_t bvm_cap_attenuate(const bvm_cap_token_t* parent,
                                  const bvm_cap_caveat_t* next_caveat,
                                  bvm_cap_token_t* out) {
  if (parent == nullptr || next_caveat == nullptr || out == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  if (parent->magic != BVM_CAP_MAGIC || parent->caveat_count == 0 ||
      parent->caveat_count >= BVM_CAP_MAX_CAVEATS) {
    return BVM_ERR_CAP_DENIED;
  }
  const bvm_cap_caveat_t& prev = parent->caveats[parent->caveat_count - 1];
  if (!is_narrowing(prev, *next_caveat)) return BVM_ERR_CAP_DENIED;
  *out = *parent;
  out->caveats[out->caveat_count] = *next_caveat;
  ++out->caveat_count;
  uint8_t next_mac[32]{};
  hash_caveat_mac(parent->chain_mac, *next_caveat, next_mac);
  std::memcpy(out->chain_mac, next_mac, 32);
  bvm_secure_zero(next_mac, sizeof(next_mac));
  return BVM_OK;
}

BVM_API int32_t bvm_cap_verify(const bvm_cap_token_t* tok,
                               const uint8_t issuer_pk[32],
                               const bvm_cap_request_t* req) {
  if (tok == nullptr || issuer_pk == nullptr || req == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  if (tok->magic != BVM_CAP_MAGIC || tok->caveat_count == 0 ||
      tok->caveat_count > BVM_CAP_MAX_CAVEATS) {
    return BVM_ERR_CAP_DENIED;
  }
  if (bvm_ed25519_verify(tok->root_mac, 32, issuer_pk, tok->root_sig) != BVM_OK) {
    return BVM_ERR_AUTH_FAIL;
  }
  // Recompute full HMAC delegation chain & verify monotonic attenuation.
  uint8_t cur_mac[32]{};
  std::memcpy(cur_mac, tok->root_mac, 32);
  for (uint32_t i = 1; i < tok->caveat_count; ++i) {
    if (!is_narrowing(tok->caveats[i - 1], tok->caveats[i])) return BVM_ERR_CAP_DENIED;
    uint8_t nm[32]{};
    hash_caveat_mac(cur_mac, tok->caveats[i], nm);
    std::memcpy(cur_mac, nm, 32);
  }
  if (!bvm_ct_equal(cur_mac, tok->chain_mac, 32)) return BVM_ERR_TAMPERED;

  const bvm_cap_caveat_t& eff = tok->caveats[tok->caveat_count - 1];
  if (req->now_epoch > eff.expiry_epoch) return BVM_ERR_CAP_DENIED;
  if (req->usd_amount < 0.0 || req->usd_amount > eff.max_usd) return BVM_ERR_CAP_DENIED;
  if (eff.no_network && req->uses_network) return BVM_ERR_CAP_DENIED;
  if (!tool_in_list(eff.allowed_tools, req->tool)) return BVM_ERR_CAP_DENIED;
  if (!path_prefix_ok(eff.path_prefix, req->path)) return BVM_ERR_CAP_DENIED;
  if (eff.agent_id[0] != '\0' && std::strcmp(eff.agent_id, "*") != 0 &&
      (req->agent_id == nullptr || std::strcmp(eff.agent_id, req->agent_id) != 0)) {
    return BVM_ERR_CAP_DENIED;
  }
  return BVM_OK;
}

}  // extern "C"
