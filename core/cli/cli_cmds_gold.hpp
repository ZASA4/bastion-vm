#ifndef BVM_CLI_CMDS_GOLD_HPP
#define BVM_CLI_CMDS_GOLD_HPP

#include "bastion_vm.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace bvm_cli {

inline bool read_bin_file(const char* path, std::vector<uint8_t>& out) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) return false;
  out.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
  return true;
}

inline int cmd_verify_x509() {
  uint8_t rs[32]{0xA1}, is[32]{0xA2}, ls[32]{0xA3};
  uint8_t rpk[32]{}, rsk[64]{}, ipk[32]{}, isk[64]{}, lpk[32]{}, lsk[64]{};
  bvm_ed25519_keypair(rs, rpk, rsk);
  bvm_ed25519_keypair(is, ipk, isk);
  bvm_ed25519_keypair(ls, lpk, lsk);
  constexpr uint64_t kNow = 1760000100ull;

  uint8_t rder[BVM_X509_MAX_DER_BYTES]{}, ider[BVM_X509_MAX_DER_BYTES]{}, lder[BVM_X509_MAX_DER_BYTES]{};
  size_t rlen = 0, ilen = 0, llen = 0;
  bvm_x509_cert_params_t rp{1, 1, 1, 1, kNow - 3600, kNow + 86400, "BastionRootCA", "BastionRootCA", nullptr, {}, {}};
  std::memcpy(rp.subject_ed_pk, rpk, 32); std::memcpy(rp.issuer_ed_sk, rsk, 64);
  bvm_x509_cert_params_t ip{2, 1, 1, 0, kNow - 3600, kNow + 86400, "BastionRootCA", "BastionIntCA", nullptr, {}, {}};
  std::memcpy(ip.subject_ed_pk, ipk, 32); std::memcpy(ip.issuer_ed_sk, rsk, 64);
  bvm_x509_cert_params_t lp{3, 0, 0, 0, kNow - 3600, kNow + 86400, "BastionIntCA", "agent-01", "spiffe://corp.local/agent/01", {}, {}};
  std::memcpy(lp.subject_ed_pk, lpk, 32); std::memcpy(lp.issuer_ed_sk, isk, 64);

  if (bvm_x509_build_cert(&rp, rder, sizeof(rder), &rlen) != BVM_OK ||
      bvm_x509_build_cert(&ip, ider, sizeof(ider), &ilen) != BVM_OK ||
      bvm_x509_build_cert(&lp, lder, sizeof(lder), &llen) != BVM_OK) return 1;

  uint8_t crl[2048]{}; size_t clen = 0;
  const uint64_t rev[1] = {99ull};
  bvm_x509_build_crl("BastionIntCA", kNow - 60, kNow + 3600, rev, 1, isk, crl, sizeof(crl), &clen);

  const uint8_t* chain[2] = {lder, ider};
  const size_t lens[2] = {llen, ilen};
  bvm_x509_cert_t leaf{};
  char svid[BVM_X509_SPIFFE_CAP]{};
  const bool ok = bvm_x509_verify_chain(chain, lens, 2, rder, rlen, crl, clen, kNow, &leaf) == BVM_OK &&
                  bvm_x509_extract_spiffe(&leaf, "corp.local", svid, sizeof(svid)) == BVM_OK;
  std::printf("{\"x509_chain_verified\":%s,\"spiffe_uri\":\"%s\"}\n", ok ? "true" : "false", svid);
  return ok ? 0 : 1;
}

inline int cmd_frost_demo() {
  constexpr uint8_t kT = 3, kN = 5;
  bvm_frost_vss_commit_t coms[kN]{};
  bvm_frost_share_t deal_sh[kN][kN]{};
  for (uint8_t d = 0; d < kN; ++d) {
    uint8_t sd[32]{}; sd[0] = static_cast<uint8_t>(0xB0 + d);
    if (bvm_frost_dkg_deal(static_cast<uint8_t>(d + 1), kT, kN, sd, &coms[d], deal_sh[d]) != BVM_OK) return 1;
  }
  bvm_frost_keypkg_t pkgs[kN]{};
  for (uint8_t r = 0; r < kN; ++r) {
    bvm_frost_share_t mine[kN]{};
    for (uint8_t d = 0; d < kN; ++d) mine[d] = deal_sh[d][r];
    if (bvm_frost_dkg_finalize(static_cast<uint8_t>(r + 1), kT, kN, mine, coms, &pkgs[r]) != BVM_OK) return 1;
  }
  const uint8_t idx[kT] = {0, 2, 4};
  bvm_frost_nonce_secret_t ns[kT]{};
  bvm_frost_nonce_commit_t nc[kT]{};
  for (uint8_t i = 0; i < kT; ++i) {
    uint8_t rs[32]{}; rs[0] = static_cast<uint8_t>(0xC0 + i);
    bvm_frost_commit(&pkgs[idx[i]], rs, &ns[i], &nc[i]);
  }
  const uint8_t msg[] = "bastion-frost-3of5";
  bvm_frost_sig_share_t ss[kT]{};
  for (uint8_t i = 0; i < kT; ++i) {
    bvm_frost_sign_share(&pkgs[idx[i]], &ns[i], nc, kT, msg, sizeof(msg) - 1, &ss[i]);
  }
  uint8_t sig[64]{}, blamed = 0;
  const bool ok = bvm_frost_aggregate(&pkgs[0], nc, ss, kT, msg, sizeof(msg) - 1, sig, &blamed) == BVM_OK &&
                  bvm_ed25519_verify(msg, sizeof(msg) - 1, pkgs[0].group_pk, sig) == BVM_OK;
  std::printf("{\"frost_3of5_verified\":%s,\"rfc8032_sig_bytes\":64,\"blamed_id\":%u}\n",
              ok ? "true" : "false", blamed);
  return ok ? 0 : 1;
}

inline int cmd_scan_media(const char* path) {
  std::vector<uint8_t> buf;
  if (!read_bin_file(path, buf)) return 1;
  bvm_media_scan_result_t r{};
  if (bvm_multimodal_scan(buf.data(), buf.size(), &r) != BVM_OK) return 1;
  std::printf("{\"kind\":%u,\"blocked\":%s,\"polyglot\":%s,\"reason\":\"%s\"}\n",
              r.kind, r.blocked ? "true" : "false", r.polyglot_detected ? "true" : "false", r.reason);
  return 0;
}

inline int cmd_scan_model(const char* path) {
  std::vector<uint8_t> buf;
  if (!read_bin_file(path, buf)) return 1;
  const std::string p(path ? path : "");
  bvm_model_scan_result_t r{};
  int32_t rc = BVM_OK;
  if (p.size() >= 5 && p.substr(p.size() - 5) == ".gguf") rc = bvm_model_scan_gguf(buf.data(), buf.size(), &r);
  else if (buf.size() >= 4 && std::memcmp(buf.data(), "GGUF", 4) == 0) rc = bvm_model_scan_gguf(buf.data(), buf.size(), &r);
  else if (p.size() >= 12 && p.substr(p.size() - 12) == ".safetensors") rc = bvm_model_scan_safetensors(buf.data(), buf.size(), &r);
  else rc = bvm_model_scan_pickle(buf.data(), buf.size(), &r);
  if (rc != BVM_OK) return 1;
  std::printf("{\"format\":%u,\"blocked\":%s,\"symbol\":\"%s\",\"reason\":\"%s\"}\n",
              r.format, r.blocked ? "true" : "false", r.dangerous_symbol, r.reason);
  return 0;
}

inline int cmd_export_smt2() {
  const char* d1 = "DENY when tool == \"shell\"\nALLOW when tool == \"read\"\n";
  const char* d2 = "ALLOW when tool == \"read\"\n";
  bvm_program_t p1{}, p2{};
  if (bvm_compile(d1, std::strlen(d1), &p1) != BVM_OK ||
      bvm_compile(d2, std::strlen(d2), &p2) != BVM_OK) return 1;
  char buf[16384]{}; size_t olen = 0;
  if (bvm_export_smtlib2(&p1, &p2, buf, sizeof(buf), &olen) != BVM_OK) return 1;
  std::fwrite(buf, 1, olen, stdout);
  if (olen > 0 && buf[olen - 1] != '\n') std::putchar('\n');
  return 0;
}

inline int cmd_hsm_rewrap_demo() {
  uint8_t pin[32]{0x77}, pk[32]{}, dek[32]{0xDE, 0xAD}, n1[12]{1}, n2[12]{2}, out[64]{};
  bvm_hsm_session_t* s = nullptr;
  if (bvm_hsm_open(pin, &s) != BVM_OK) return 1;
  bvm_hsm_wrapped_dek_t w1{}, w2{};
  size_t olen = 0;
  const bool ok = bvm_hsm_generate_key(s, 1, BVM_HSM_USAGE_WRAP_ONLY, pk) == BVM_OK &&
                  bvm_hsm_generate_key(s, 2, BVM_HSM_USAGE_WRAP_ONLY, pk) == BVM_OK &&
                  bvm_hsm_wrap_dek(s, 1, dek, 32, n1, &w1) == BVM_OK &&
                  bvm_hsm_rewrap_dek(s, &w1, 2, n2, &w2) == BVM_OK &&
                  bvm_hsm_unwrap_dek(s, &w2, out, sizeof(out), &olen) == BVM_OK &&
                  olen == 32 && std::memcmp(dek, out, 32) == 0;
  bvm_hsm_close(s);
  std::printf("{\"hsm_rewrap_verified\":%s,\"new_kek_id\":%u}\n", ok ? "true" : "false", w2.kek_id);
  return ok ? 0 : 1;
}

}  // namespace bvm_cli

#endif  // BVM_CLI_CMDS_GOLD_HPP