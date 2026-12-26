#include "bvm_x509.h"
#include "bvm_auth.h"
#include "bvm_crypto.h"
#include "bvm_tls13.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

void chk_x509(bool cond, const char* msg, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[x509]: %s\n", msg); ++fails; }
}

}  // namespace

int run_x509_tests() {
  int fails = 0;
  uint8_t rseed[32]{0x11}, rpk[32]{}, rsk[64]{};
  uint8_t iseed[32]{0x22}, ipk[32]{}, isk[64]{};
  uint8_t lseed[32]{0x33}, lpk[32]{}, lsk[64]{};
  bvm_ed25519_keypair(rseed, rpk, rsk);
  bvm_ed25519_keypair(iseed, ipk, isk);
  bvm_ed25519_keypair(lseed, lpk, lsk);

  const uint64_t t_nb = 1700000000ULL;
  const uint64_t t_na = 1900000000ULL;
  const uint64_t t_now = 1750000000ULL;

  // 1. Root CA (pathLen=1)
  bvm_x509_cert_params_t rp{};
  rp.serial = 1; rp.is_ca = 1; rp.has_path_len = 1; rp.path_len = 1;
  rp.not_before_unix = t_nb; rp.not_after_unix = t_na;
  rp.issuer_cn = "Bastion Root CA"; rp.subject_cn = "Bastion Root CA";
  std::memcpy(rp.subject_ed_pk, rpk, 32);
  std::memcpy(rp.issuer_ed_sk, rsk, 64);
  uint8_t root_der[2048]{}; size_t root_len = 0;
  chk_x509(bvm_x509_build_cert(&rp, root_der, sizeof(root_der), &root_len) == BVM_OK, "build root", fails);

  // 2. Intermediate CA (pathLen=0)
  bvm_x509_cert_params_t ip{};
  ip.serial = 100; ip.is_ca = 1; ip.has_path_len = 1; ip.path_len = 0;
  ip.not_before_unix = t_nb; ip.not_after_unix = t_na;
  ip.issuer_cn = "Bastion Root CA";
  ip.subject_cn = "Bastion Intermediate CA";
  std::memcpy(ip.subject_ed_pk, ipk, 32);
  std::memcpy(ip.issuer_ed_sk, rsk, 64);
  uint8_t inter_der[2048]{}; size_t inter_len = 0;
  chk_x509(bvm_x509_build_cert(&ip, inter_der, sizeof(inter_der), &inter_len) == BVM_OK, "build inter", fails);

  // 3. Leaf SVID cert
  bvm_x509_cert_params_t lp{};
  lp.serial = 5001; lp.is_ca = 0;
  lp.not_before_unix = t_nb; lp.not_after_unix = t_na;
  lp.issuer_cn = "Bastion Intermediate CA"; lp.subject_cn = "agent-gateway-01";
  lp.spiffe_uri = "spiffe://corp.internal/ns/prod/sa/agent-gateway";
  std::memcpy(lp.subject_ed_pk, lpk, 32);
  std::memcpy(lp.issuer_ed_sk, isk, 64);
  uint8_t leaf_der[2048]{}; size_t leaf_len = 0;
  chk_x509(bvm_x509_build_cert(&lp, leaf_der, sizeof(leaf_der), &leaf_len) == BVM_OK, "build leaf", fails);

  // Valid 3-tier chain verification + SPIFFE SVID extraction
  const uint8_t* chain[2] = {leaf_der, inter_der};
  const size_t lens[2] = {leaf_len, inter_len};
  bvm_x509_cert_t parsed_leaf{};
  chk_x509(bvm_x509_verify_chain(chain, lens, 2, root_der, root_len, nullptr, 0, t_now, &parsed_leaf) == BVM_OK,
           "valid 3-tier chain", fails);
  char svid[192]{};
  chk_x509(bvm_x509_extract_spiffe(&parsed_leaf, "corp.internal", svid, sizeof(svid)) == BVM_OK &&
           std::strcmp(svid, lp.spiffe_uri) == 0, "spiffe svid extracted", fails);
  chk_x509(bvm_x509_extract_spiffe(&parsed_leaf, "evil.org", svid, sizeof(svid)) == BVM_ERR_AUTH_FAIL,
           "wrong trust domain rejected", fails);

  // TLS 1.3 & Auth X.509 integration helpers
  chk_x509(bvm_auth_verify_spiffe_x509(chain, lens, 2, root_der, root_len, nullptr, 0,
                                         t_now, "corp.internal", svid, sizeof(svid)) == BVM_OK,
           "auth spiffe x509 ok", fails);
  bvm_tls13_cfg_t tcfg{};
  tcfg.cipher_suite = BVM_TLS13_SUITE_AES256_GCM_SHA256;
  bvm_tls13_conn_t* tconn = bvm_tls13_create(&tcfg);
  chk_x509(bvm_tls13_verify_peer_x509(tconn, chain, lens, 2, root_der, root_len, nullptr, 0,
                                      t_now, "corp.internal", svid, sizeof(svid)) == BVM_OK,
           "tls13 x509 peer ok", fails);
  bvm_tls13_destroy(tconn);

  // Expired cert rejected
  chk_x509(bvm_x509_verify_chain(chain, lens, 2, root_der, root_len, nullptr, 0, t_na + 10, nullptr) == BVM_ERR_AUTH_FAIL,
           "expired rejected", fails);

  // Revoked leaf on signed CRL rejected
  uint64_t rev[2] = {4999, 5001};
  uint8_t crl_der[2048]{}; size_t crl_len = 0;
  chk_x509(bvm_x509_build_crl("Bastion Intermediate CA", t_nb, t_na, rev, 2, isk, crl_der, sizeof(crl_der), &crl_len) == BVM_OK,
           "build crl", fails);
  chk_x509(bvm_x509_verify_chain(chain, lens, 2, root_der, root_len, crl_der, crl_len, t_now, nullptr) == BVM_ERR_REVOKED,
           "revoked leaf rejected", fails);

  // Non-CA intermediate spoofing rejected
  bvm_x509_cert_params_t fake_ip = ip;
  fake_ip.is_ca = 0;
  uint8_t fake_inter[2048]{}; size_t fake_inter_len = 0;
  bvm_x509_build_cert(&fake_ip, fake_inter, sizeof(fake_inter), &fake_inter_len);
  const uint8_t* bad_chain[2] = {leaf_der, fake_inter};
  const size_t bad_lens[2] = {leaf_len, fake_inter_len};
  chk_x509(bvm_x509_verify_chain(bad_chain, bad_lens, 2, root_der, root_len, nullptr, 0, t_now, nullptr) == BVM_ERR_AUTH_FAIL,
           "non-ca intermediate rejected", fails);

  // pathLenConstraint=0 violated by sub-intermediate
  bvm_x509_cert_params_t rp0 = rp; rp0.path_len = 0;
  uint8_t root0[2048]{}; size_t root0_len = 0;
  bvm_x509_build_cert(&rp0, root0, sizeof(root0), &root0_len);
  chk_x509(bvm_x509_verify_chain(chain, lens, 2, root0, root0_len, nullptr, 0, t_now, nullptr) == BVM_ERR_AUTH_FAIL,
           "pathLen violation rejected", fails);

  // Non-canonical BER length malleability & trailing garbage rejected
  std::vector<uint8_t> ber_indef = {0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00};
  chk_x509(bvm_x509_parse_der(ber_indef.data(), ber_indef.size(), &parsed_leaf) == BVM_ERR_AUTH_FAIL,
           "ber indefinite length rejected", fails);
  std::vector<uint8_t> ber_nonmin = {0x30, 0x81, 0x03, 0x02, 0x01, 0x01};
  chk_x509(bvm_x509_parse_der(ber_nonmin.data(), ber_nonmin.size(), &parsed_leaf) == BVM_ERR_AUTH_FAIL,
           "ber non-minimal length rejected", fails);
  std::vector<uint8_t> trailing(leaf_der, leaf_der + leaf_len);
  trailing.push_back(0x00);
  chk_x509(bvm_x509_parse_der(trailing.data(), trailing.size(), &parsed_leaf) == BVM_ERR_AUTH_FAIL,
           "trailing garbage rejected", fails);

  // 1-bit cert tampering rejected
  for (size_t i = 0; i < leaf_len; i += (leaf_len / 12 + 1)) {
    std::vector<uint8_t> tam(leaf_der, leaf_der + leaf_len);
    tam[i] ^= 0x01u;
    const uint8_t* tchain[2] = {tam.data(), inter_der};
    const size_t tlens[2] = {tam.size(), inter_len};
    chk_x509(bvm_x509_verify_chain(tchain, tlens, 2, root_der, root_len, nullptr, 0, t_now, nullptr) != BVM_OK,
             "1-bit tamper rejected", fails);
  }
  return fails;
}
