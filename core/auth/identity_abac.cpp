#include "bvm_auth.h"
#include "bvm_crypto.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

int b64url_val(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

bool b64url_decode(const char* in, size_t n, std::vector<uint8_t>& out) {
  out.clear();
  if (n == 0) return true;
  if (n % 4u == 1u) return false;
  uint32_t acc = 0; int bits = 0;
  for (size_t i = 0; i < n; ++i) {
    if (in[i] == '=') return false;  // unpadded base64url required for JWT
    const int v = b64url_val(in[i]);
    if (v < 0) return false;
    acc = (acc << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((acc >> bits) & 0xffu));
    }
  }
  return true;
}

bool json_get_str(const std::string& js, const char* key, std::string& out) {
  const std::string pat = std::string("\"") + key + "\"";
  const size_t p = js.find(pat);
  if (p == std::string::npos) return false;
  size_t c = js.find(':', p + pat.size());
  if (c == std::string::npos) return false;
  ++c;
  while (c < js.size() && (js[c] == ' ' || js[c] == '\t')) ++c;
  if (c >= js.size() || js[c] != '"') return false;
  ++c;
  out.clear();
  while (c < js.size() && js[c] != '"') {
    if (js[c] == '\\') return false;  // reject escape confusion in JWT claims
    out.push_back(js[c++]);
  }
  return c < js.size() && js[c] == '"';
}

bool json_get_u64(const std::string& js, const char* key, uint64_t& out) {
  const std::string pat = std::string("\"") + key + "\"";
  const size_t p = js.find(pat);
  if (p == std::string::npos) return false;
  size_t c = js.find(':', p + pat.size());
  if (c == std::string::npos) return false;
  ++c;
  while (c < js.size() && (js[c] == ' ' || js[c] == '\t')) ++c;
  if (c >= js.size() || js[c] < '0' || js[c] > '9') return false;
  uint64_t val = 0;
  while (c < js.size() && js[c] >= '0' && js[c] <= '9') {
    val = val * 10u + static_cast<uint64_t>(js[c++] - '0');
  }
  out = val;
  return true;
}

void copy_str(char* dst, size_t cap, const std::string& src) {
  if (cap == 0) return;
  const size_t n = src.size() < cap - 1u ? src.size() : cap - 1u;
  if (n > 0) std::memcpy(dst, src.data(), n);
  dst[n] = '\0';
}

bool is_domain_char(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_jwt_verify(const char* token, size_t len,
                               const bvm_auth_policy_t* policy,
                               bvm_auth_claims_t* out_claims) {
  if (!token || !policy || !out_claims || len == 0 || len > 8192u) return BVM_ERR_INVALID_ARG;
  if (policy->pinned_alg != BVM_AUTH_ALG_HS256 && policy->pinned_alg != BVM_AUTH_ALG_EDDSA) {
    return BVM_ERR_AUTH_FAIL;
  }
  if (!policy->verify_key || policy->verify_key_len == 0) return BVM_ERR_INVALID_ARG;
  if (policy->pinned_alg == BVM_AUTH_ALG_EDDSA && policy->verify_key_len != 32u) return BVM_ERR_INVALID_ARG;

  std::memset(out_claims, 0, sizeof(*out_claims));
  const std::string tok(token, len);
  const size_t dot1 = tok.find('.');
  if (dot1 == std::string::npos || dot1 == 0) return BVM_ERR_AUTH_FAIL;
  const size_t dot2 = tok.find('.', dot1 + 1);
  if (dot2 == std::string::npos || dot2 == dot1 + 1 || tok.find('.', dot2 + 1) != std::string::npos) {
    return BVM_ERR_AUTH_FAIL;
  }

  std::vector<uint8_t> hdr_b, pay_b, sig_b;
  if (!b64url_decode(tok.data(), dot1, hdr_b) ||
      !b64url_decode(tok.data() + dot1 + 1, dot2 - dot1 - 1, pay_b) ||
      !b64url_decode(tok.data() + dot2 + 1, len - dot2 - 1, sig_b)) {
    return BVM_ERR_AUTH_FAIL;
  }
  const std::string hdr(reinterpret_cast<const char*>(hdr_b.data()), hdr_b.size());
  const std::string pay(reinterpret_cast<const char*>(pay_b.data()), pay_b.size());

  std::string alg, kid;
  if (!json_get_str(hdr, "alg", alg)) return BVM_ERR_AUTH_FAIL;
  if (policy->pinned_alg == BVM_AUTH_ALG_HS256 && alg != "HS256") return BVM_ERR_AUTH_FAIL;
  if (policy->pinned_alg == BVM_AUTH_ALG_EDDSA && alg != "EdDSA") return BVM_ERR_AUTH_FAIL;

  if (json_get_str(hdr, "kid", kid)) {
    for (size_t i = 0; i < policy->revoked_kid_count; ++i) {
      if (policy->revoked_kids && policy->revoked_kids[i] && kid == policy->revoked_kids[i]) {
        return BVM_ERR_REVOKED;
      }
    }
    copy_str(out_claims->kid, sizeof(out_claims->kid), kid);
  }

  const uint8_t* signed_ptr = reinterpret_cast<const uint8_t*>(tok.data());
  if (policy->pinned_alg == BVM_AUTH_ALG_HS256) {
    if (sig_b.size() != 32u) return BVM_ERR_AUTH_FAIL;
    uint8_t mac[32]{};
    bvm_hmac_sha256(policy->verify_key, policy->verify_key_len, signed_ptr, dot2, mac);
    if (!bvm_ct_equal(mac, sig_b.data(), 32)) return BVM_ERR_AUTH_FAIL;
  } else {
    if (sig_b.size() != 64u) return BVM_ERR_AUTH_FAIL;
    if (bvm_ed25519_verify(signed_ptr, dot2, policy->verify_key, sig_b.data()) != BVM_OK) {
      return BVM_ERR_AUTH_FAIL;
    }
  }

  std::string sub, iss, aud, tenant, spiffe;
  json_get_str(pay, "sub", sub);
  json_get_str(pay, "iss", iss);
  json_get_str(pay, "aud", aud);
  json_get_str(pay, "tenant_id", tenant);
  json_get_str(pay, "spiffe_id", spiffe);
  uint64_t exp = 0, nbf = 0, role_m = 0, clr = 0;
  if (!json_get_u64(pay, "exp", exp)) return BVM_ERR_AUTH_FAIL;
  json_get_u64(pay, "nbf", nbf);
  json_get_u64(pay, "role_mask", role_m);
  json_get_u64(pay, "clearance", clr);

  if (policy->now_unix_s > exp + policy->clock_skew_s) return BVM_ERR_AUTH_FAIL;
  if (nbf > 0 && policy->now_unix_s + policy->clock_skew_s < nbf) return BVM_ERR_AUTH_FAIL;
  if (policy->expected_iss && policy->expected_iss[0] != '\0' && iss != policy->expected_iss) return BVM_ERR_AUTH_FAIL;
  if (policy->expected_aud && policy->expected_aud[0] != '\0' && aud != policy->expected_aud) return BVM_ERR_AUTH_FAIL;
  if (!spiffe.empty()) {
    char dom[64]{}, path[128]{};
    if (bvm_spiffe_validate(spiffe.data(), spiffe.size(), nullptr, dom, sizeof(dom), path, sizeof(path)) != BVM_OK) {
      return BVM_ERR_AUTH_FAIL;
    }
  }

  copy_str(out_claims->sub, sizeof(out_claims->sub), sub);
  copy_str(out_claims->iss, sizeof(out_claims->iss), iss);
  copy_str(out_claims->aud, sizeof(out_claims->aud), aud);
  copy_str(out_claims->tenant_id, sizeof(out_claims->tenant_id), tenant);
  copy_str(out_claims->spiffe_id, sizeof(out_claims->spiffe_id), spiffe);
  out_claims->exp = exp;
  out_claims->nbf = nbf;
  out_claims->role_mask = static_cast<uint32_t>(role_m);
  out_claims->clearance_level = static_cast<uint32_t>(clr);
  return BVM_OK;
}

BVM_API int32_t bvm_spiffe_validate(const char* uri, size_t len, const char* expected_domain,
    char* out_domain, size_t domain_cap, char* out_path, size_t path_cap) {
  if (!uri || len < 10u || len > 2048u) return BVM_ERR_INVALID_ARG;
  if (std::memcmp(uri, "spiffe://", 9) != 0) return BVM_ERR_INVALID_ARG;
  const std::string s(uri + 9, len - 9);
  if (s.find('?') != std::string::npos || s.find('#') != std::string::npos ||
      s.find('@') != std::string::npos || s.find("..") != std::string::npos ||
      s.find("//") != std::string::npos) {
    return BVM_ERR_INVALID_ARG;
  }
  const size_t slash = s.find('/');
  if (slash == std::string::npos || slash == 0 || slash > 255u) return BVM_ERR_INVALID_ARG;
  const std::string dom = s.substr(0, slash);
  const std::string path = s.substr(slash);
  if (path.size() < 2u || path.back() == '/') return BVM_ERR_INVALID_ARG;
  for (char c : dom) if (!is_domain_char(c)) return BVM_ERR_INVALID_ARG;
  if (expected_domain && expected_domain[0] != '\0' && dom != expected_domain) return BVM_ERR_AUTH_FAIL;
  if (out_domain) copy_str(out_domain, domain_cap, dom);
  if (out_path) copy_str(out_path, path_cap, path);
  return BVM_OK;
}

BVM_API int32_t bvm_abac_resolve(const bvm_auth_claims_t* claims,
                                 uint32_t required_role_bit,
                                 uint32_t required_clearance,
                                 int* out_allowed) {
  if (!claims || !out_allowed) return BVM_ERR_INVALID_ARG;
  const bool role_ok = (required_role_bit == 0u) || ((claims->role_mask & required_role_bit) != 0u);
  const bool clr_ok = (claims->clearance_level >= required_clearance);
  *out_allowed = (role_ok && clr_ok) ? 1 : 0;
  return BVM_OK;
}

}  // extern "C"
