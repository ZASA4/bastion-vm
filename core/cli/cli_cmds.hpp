#ifndef BVM_CLI_CMDS_HPP
#define BVM_CLI_CMDS_HPP

#include "bastion_vm.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace bvm_cli {

inline int cmd_check_temporal() {
  bvm_temporal_engine_t eng;
  bvm_temporal_init(&eng);
  bvm_temporal_add_require_between(&eng, "fin_transfer", "quorum_approved", "web_fetch", 5000);
  const bvm_temporal_edge_t edges[] = {
    {"start", "web_fetch"}, {"web_fetch", "fin_transfer"},
    {"web_fetch", "quorum_approved"}, {"quorum_approved", "fin_transfer"},
  };
  bvm_temporal_trace_t tr{};
  bvm_temporal_find_counterexample(&eng, edges, 4, "start", &tr);
  uint32_t vio = 0;
  bvm_temporal_step(&eng, "web_fetch", 100, &vio);
  const int32_t blocked = bvm_temporal_step(&eng, "fin_transfer", 200, &vio);
  std::printf("{\"temporal_blocked\":%s,\"counterexample_steps\":%u}\n",
              blocked == BVM_ERR_TEMPORAL ? "true" : "false", tr.step_count);
  return (blocked == BVM_ERR_TEMPORAL && tr.found == 1) ? 0 : 1;
}

inline int cmd_check_ssrf(const char* url) {
  bvm_ssrf_policy_t pol;
  bvm_ssrf_policy_init(&pol, 0);
  const int32_t st = bvm_ssrf_check(&pol, url, std::strlen(url));
  std::printf("{\"url\":\"%s\",\"status\":\"%s\",\"blocked\":%s}\n",
              url, bvm_status_str(st), st == BVM_ERR_SSRF ? "true" : "false");
  return 0;
}

inline int cmd_verify_consistency(uint64_t m, uint64_t n) {
  if (m == 0 || m > n || n > 1024) return 1;
  std::vector<uint8_t> leaves(n * 32u);
  for (uint64_t i = 0; i < n; ++i) {
    const std::string s = "leaf-" + std::to_string(i);
    bvm_sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size(), leaves.data() + i * 32u);
  }
  uint8_t r1[32]{}, r2[32]{};
  bvm_merkle_root_rfc6962(leaves.data(), m, r1);
  bvm_merkle_root_rfc6962(leaves.data(), n, r2);
  bvm_rfc6962_proof_t pf{};
  const int32_t ok = (bvm_merkle_prove_consistency(leaves.data(), m, n, &pf) == BVM_OK &&
                      bvm_merkle_verify_consistency(r1, r2, &pf) == BVM_OK) ? 1 : 0;
  std::printf("{\"consistent\":%s,\"first_size\":%llu,\"second_size\":%llu,\"proof_nodes\":%u}\n",
              ok ? "true" : "false", static_cast<unsigned long long>(m),
              static_cast<unsigned long long>(n), pf.node_count);
  return ok ? 0 : 1;
}

inline int cmd_verify_bundle() {
  uint8_t seed[32]{0x66}, pk[32]{}, sk[64]{}, key[32]{0x77};
  bvm_ed25519_keypair(seed, pk, sk);
  const std::string path = "/tmp/bvm_cli_bundle.wal";
  std::remove(path.c_str());
  bvm_wal_t* w = bvm_wal_open(path.c_str(), key);
  for (int i = 0; i < 8; ++i) {
    const std::string msg = "ev-" + std::to_string(i);
    bvm_wal_append(w, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), nullptr, nullptr);
  }
  bvm_regulator_bundle_t bnd{};
  bvm_wal_export_bundle(w, 3, 8, sk, &bnd);
  const int32_t st = bvm_wal_verify_bundle(&bnd, pk);
  bvm_wal_close(w);
  std::remove(path.c_str());
  std::printf("{\"bundle_verified\":%s,\"first_size\":3,\"second_size\":8}\n",
              st == BVM_OK ? "true" : "false");
  return st == BVM_OK ? 0 : 1;
}

inline int cmd_shamir_demo() {
  uint8_t secret[32]{}, seed[32]{0x91}, rec[32]{};
  for (int i = 0; i < 32; ++i) secret[i] = static_cast<uint8_t>(i + 1);
  bvm_shamir_share_t shares[5]{};
  bvm_shamir_split(secret, 3, 5, seed, shares);
  bvm_shamir_share_t sub[3] = {shares[0], shares[2], shares[4]};
  const int32_t st = bvm_shamir_combine(sub, 3, rec);
  const bool exact = (st == BVM_OK && std::memcmp(secret, rec, 32) == 0);
  std::printf("{\"shamir_3of5_verified\":%s,\"shares\":5,\"threshold\":3}\n",
              exact ? "true" : "false");
  return exact ? 0 : 1;
}

inline int cmd_serve_native_probe() {
  uint8_t seed[32]{0x42}, pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);
  bvm_proxy_cfg_t cfg{};
  cfg.bind_host = "127.0.0.1";
  cfg.bind_port = 0;
  cfg.worker_threads = 2;
  std::memcpy(cfg.signer_sk, sk, 64);
  bvm_net_proxy_t* px = bvm_net_proxy_create(&cfg);
  const int32_t ok = px ? bvm_net_proxy_start(px) : BVM_ERR_INTERNAL;
  const uint16_t port = ok == BVM_OK ? bvm_net_proxy_port(px) : 0;
  std::printf("{\"native_proxy_ready\":%s,\"ephemeral_port\":%u,\"version\":\"%s\"}\n",
              ok == BVM_OK ? "true" : "false", port, bvm_version());
  bvm_net_proxy_destroy(px);
  return ok == BVM_OK ? 0 : 1;
}

inline int cmd_post() {
  uint8_t seed[32]{0x41}, pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);
  bvm_post_report_t rep{};
  const int32_t rc = bvm_post_run(sk, &rep);
  const bool sig_ok = (rc == BVM_OK && bvm_post_verify_report(&rep, pk) == BVM_OK);
  std::printf("{\"post_passed\":%s,\"kat_mask\":%u,\"elapsed_us\":%u,\"binary_digest_ok\":%s,\"attestation_verified\":%s}\n",
              rep.passed ? "true" : "false", rep.kat_mask, rep.elapsed_us,
              rep.binary_digest_ok ? "true" : "false", sig_ok ? "true" : "false");
  return sig_ok ? 0 : 1;
}

inline int cmd_pqc_demo() {
  uint8_t pk[BVM_HYBRID_KEM_PK_BYTES]{}, sk[BVM_HYBRID_KEM_SK_BYTES]{};
  uint8_t ct[BVM_HYBRID_KEM_CT_BYTES]{}, ss1[32]{}, ss2[32]{};
  const int32_t ok = (bvm_hybrid_kem_keygen(pk, sk) == BVM_OK &&
                      bvm_hybrid_kem_encaps(pk, ct, ss1) == BVM_OK &&
                      bvm_hybrid_kem_decaps(ct, sk, pk, ss2) == BVM_OK &&
                      bvm_ct_equal(ss1, ss2, 32) == 1) ? 1 : 0;
  std::printf("{\"pqc_hybrid_kem_verified\":%s,\"pk_bytes\":%u,\"ct_bytes\":%u,\"alg\":\"ML-KEM-768+X25519\"}\n",
              ok ? "true" : "false", BVM_HYBRID_KEM_PK_BYTES, BVM_HYBRID_KEM_CT_BYTES);
  return ok ? 0 : 1;
}

inline int cmd_smt_equiv() {
  bvm_smt_policy_t a{}, b{};
  a.mode = BVM_SMT_DENY_OVERRIDES; a.default_verdict = BVM_SMT_DENY;
  a.rules[a.rule_count++] = bvm_smt_rule_t{1, 3, BVM_SMT_WILDCARD, BVM_SMT_ALLOW, 1, 1, 0, 0.0, 500.0};
  b = a;
  b.rules[0].amount_hi = 500.01;
  bvm_smt_equiv_report_t rep{};
  const int32_t rc = bvm_smt_check_equiv(&a, &b, &rep);
  const bool ok = (rc == BVM_OK && !rep.equivalent && rep.witness.present);
  std::printf("{\"smt_counterexample_found\":%s,\"cells_checked\":%llu,\"witness_amount\":%.4f}\n",
              ok ? "true" : "false", static_cast<unsigned long long>(rep.cells_checked), rep.witness.amount);
  return ok ? 0 : 1;
}

inline int cmd_dlp_scan(const char* text) {
  bvm_dlp_result_t r{};
  const int32_t rc = bvm_dlp_classify(text, std::strlen(text), 4.5, &r);
  std::printf("{\"blocked\":%s,\"category\":\"%s\",\"flags\":%u,\"max_entropy\":%.2f}\n",
              r.blocked ? "true" : "false", r.category, r.flags, r.max_entropy);
  return rc == BVM_OK ? 0 : 1;
}

}  // namespace bvm_cli

#endif  // BVM_CLI_CMDS_HPP
