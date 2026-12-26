#include "bvm_auth.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void chk_au(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[auth]: %s\n", name); ++fails; }
}

std::string b64url_encode(const uint8_t* d, size_t n) {
  static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve(((n + 2) / 3) * 4);
  for (size_t i = 0; i < n; i += 3) {
    const uint32_t v = (uint32_t(d[i]) << 16) |
                       (i + 1 < n ? uint32_t(d[i + 1]) << 8 : 0u) |
                       (i + 2 < n ? uint32_t(d[i + 2]) : 0u);
    out.push_back(tbl[(v >> 18) & 63]);
    out.push_back(tbl[(v >> 12) & 63]);
    if (i + 1 < n) out.push_back(tbl[(v >> 6) & 63]);
    if (i + 2 < n) out.push_back(tbl[v & 63]);
  }
  return out;
}

std::string make_jwt_ed(const std::string& hdr, const std::string& pay, const uint8_t sk[64]) {
  const std::string body = b64url_encode(reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size()) + "." +
                           b64url_encode(reinterpret_cast<const uint8_t*>(pay.data()), pay.size());
  uint8_t sig[64]{};
  bvm_ed25519_sign(reinterpret_cast<const uint8_t*>(body.data()), body.size(), sk, sig);
  return body + "." + b64url_encode(sig, 64);
}

std::string make_jwt_hs(const std::string& hdr, const std::string& pay, const uint8_t* key, size_t klen) {
  const std::string body = b64url_encode(reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size()) + "." +
                           b64url_encode(reinterpret_cast<const uint8_t*>(pay.data()), pay.size());
  uint8_t mac[32]{};
  bvm_hmac_sha256(key, klen, reinterpret_cast<const uint8_t*>(body.data()), body.size(), mac);
  return body + "." + b64url_encode(mac, 32);
}

}  // namespace

int run_auth_tests() {
  int fails = 0;
  uint8_t seed[32]{0x44, 0x55}, pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);
  const char* revoked[] = {"kid-revoked"};
  const std::string good_pay =
      "{\"sub\":\"agent-1\",\"iss\":\"https://idp.bastion\",\"aud\":\"proxy\","
      "\"tenant_id\":\"acme\",\"spiffe_id\":\"spiffe://bastion.internal/ns/prod/sa/agent\","
      "\"exp\":2000,\"nbf\":900,\"role_mask\":6,\"clearance\":3}";

  bvm_auth_policy_t pol{};
  pol.pinned_alg = BVM_AUTH_ALG_EDDSA;
  pol.verify_key = pk; pol.verify_key_len = 32;
  pol.expected_iss = "https://idp.bastion";
  pol.expected_aud = "proxy";
  pol.revoked_kids = revoked; pol.revoked_kid_count = 1;
  pol.now_unix_s = 1000; pol.clock_skew_s = 30;

  // Valid EdDSA JWT
  const std::string tok_ok = make_jwt_ed("{\"alg\":\"EdDSA\",\"kid\":\"k1\"}", good_pay, sk);
  bvm_auth_claims_t cl{};
  chk_au(bvm_jwt_verify(tok_ok.data(), tok_ok.size(), &pol, &cl) == BVM_OK, "valid eddsa jwt", fails);
  chk_au(std::strcmp(cl.tenant_id, "acme") == 0 && cl.role_mask == 6u && cl.clearance_level == 3u, "claims parsed", fails);

  // ABAC
  int allowed = 0;
  chk_au(bvm_abac_resolve(&cl, 2u, 2u, &allowed) == BVM_OK && allowed == 1, "abac allow", fails);
  chk_au(bvm_abac_resolve(&cl, 8u, 2u, &allowed) == BVM_OK && allowed == 0, "abac deny role", fails);
  chk_au(bvm_abac_resolve(&cl, 2u, 4u, &allowed) == BVM_OK && allowed == 0, "abac deny clearance", fails);

  // alg:none rejected
  const std::string none_tok = b64url_encode(reinterpret_cast<const uint8_t*>("{\"alg\":\"none\"}"), 14) + "." +
                               b64url_encode(reinterpret_cast<const uint8_t*>(good_pay.data()), good_pay.size()) + ".";
  chk_au(bvm_jwt_verify(none_tok.data(), none_tok.size(), &pol, &cl) == BVM_ERR_AUTH_FAIL, "alg none reject", fails);

  // alg-confusion (HS256 signed with Ed25519 pubkey) rejected
  const std::string conf_tok = make_jwt_hs("{\"alg\":\"HS256\"}", good_pay, pk, 32);
  chk_au(bvm_jwt_verify(conf_tok.data(), conf_tok.size(), &pol, &cl) == BVM_ERR_AUTH_FAIL, "alg confusion reject", fails);

  // Revoked kid rejected
  const std::string rev_tok = make_jwt_ed("{\"alg\":\"EdDSA\",\"kid\":\"kid-revoked\"}", good_pay, sk);
  chk_au(bvm_jwt_verify(rev_tok.data(), rev_tok.size(), &pol, &cl) == BVM_ERR_REVOKED, "revoked kid reject", fails);

  // Expired / future nbf rejected
  pol.now_unix_s = 3000;
  chk_au(bvm_jwt_verify(tok_ok.data(), tok_ok.size(), &pol, &cl) == BVM_ERR_AUTH_FAIL, "expired reject", fails);
  pol.now_unix_s = 100;
  chk_au(bvm_jwt_verify(tok_ok.data(), tok_ok.size(), &pol, &cl) == BVM_ERR_AUTH_FAIL, "future nbf reject", fails);
  pol.now_unix_s = 1000;

  // Tampered payload rejected
  std::string tamp = tok_ok;
  tamp[tamp.find('.') + 5] ^= 1u;
  chk_au(bvm_jwt_verify(tamp.data(), tamp.size(), &pol, &cl) == BVM_ERR_AUTH_FAIL, "tamper reject", fails);

  // Valid HS256 JWT
  const uint8_t hs_key[32]{0x77, 0x88, 0x99};
  bvm_auth_policy_t hpol = pol;
  hpol.pinned_alg = BVM_AUTH_ALG_HS256; hpol.verify_key = hs_key; hpol.verify_key_len = 32;
  const std::string htok = make_jwt_hs("{\"alg\":\"HS256\",\"kid\":\"h1\"}", good_pay, hs_key, 32);
  chk_au(bvm_jwt_verify(htok.data(), htok.size(), &hpol, &cl) == BVM_OK, "valid hs256 jwt", fails);

  // SPIFFE validation
  char dom[64]{}, path[128]{};
  chk_au(bvm_spiffe_validate("spiffe://bastion.internal/ns/ai/sa/gw", 37, "bastion.internal",
                             dom, sizeof(dom), path, sizeof(path)) == BVM_OK, "spiffe valid", fails);
  chk_au(bvm_spiffe_validate("spiffe://evil.org/ns/ai/sa/gw", 29, "bastion.internal",
                             dom, sizeof(dom), path, sizeof(path)) == BVM_ERR_AUTH_FAIL, "spiffe domain mismatch", fails);
  chk_au(bvm_spiffe_validate("spiffe://bastion.internal/ns/../root", 36, nullptr,
                             dom, sizeof(dom), path, sizeof(path)) == BVM_ERR_INVALID_ARG, "spiffe traversal reject", fails);
  chk_au(bvm_spiffe_validate("https://bastion.internal/a", 26, nullptr,
                             dom, sizeof(dom), path, sizeof(path)) == BVM_ERR_INVALID_ARG, "spiffe scheme reject", fails);
  return fails;
}
