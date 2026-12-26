#ifndef BVM_CLI_CMDS_APEX_HPP
#define BVM_CLI_CMDS_APEX_HPP

#include "bastion_vm.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>

namespace bvm_cli {

inline int cmd_post_full() {
  uint8_t seed[32]{0x41}, pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);
  bvm_post_report_t rep{};
  const bool post_ok = bvm_post_run(sk, &rep) == BVM_OK &&
                       bvm_post_verify_report(&rep, pk) == BVM_OK;
  uint8_t key[32]{0x12}, iv[12]{0x34}, pt[16] = "cnsa2-kat-check", ct[16]{}, tag[16]{}, out[16]{};
  const bool gcm_ok = bvm_aes256_gcm_encrypt(key, iv, nullptr, 0, pt, 15, ct, tag) == BVM_OK &&
                      bvm_aes256_gcm_decrypt(key, iv, nullptr, 0, ct, 15, tag, out) == BVM_OK &&
                      std::memcmp(pt, out, 15) == 0;
  uint8_t hpk[BVM_HYBRID_SIG_PK_BYTES]{}, hsk[BVM_HYBRID_SIG_SK_BYTES]{}, hsig[BVM_HYBRID_SIG_BYTES]{};
  const bool mldsa_ok = bvm_hybrid_sig_keygen_derand(seed, key, hpk, hsk) == BVM_OK &&
                        bvm_hybrid_sig_sign(pt, 15, hsk, hsig) == BVM_OK &&
                        bvm_hybrid_sig_verify(pt, 15, hpk, hsig) == BVM_OK;
  const bool ok = post_ok && gcm_ok && mldsa_ok;
  std::printf("{\"post_full_passed\":%s,\"aes_gcm_hw\":%s,\"mldsa65_hybrid_ok\":%s,\"binary_digest_ok\":%s}\n",
              ok ? "true" : "false", bvm_aes256_gcm_has_hw() ? "true" : "false",
              mldsa_ok ? "true" : "false", rep.binary_digest_ok ? "true" : "false");
  return ok ? 0 : 1;
}

inline int cmd_zk_demo() {
  uint8_t blind[32]{0x55}, seed[32]{0x66};
  const uint8_t ctx[] = "cli-zk|limit=500";
  bvm_zk_commitment_t cm{};
  bvm_zk_range_proof_t pf{};
  const bool ok = bvm_zk_commit(250, blind, &cm) == BVM_OK &&
                  bvm_zk_prove_range(250, 500, blind, ctx, sizeof(ctx) - 1, seed, &pf) == BVM_OK &&
                  bvm_zk_verify_range(&cm, 500, ctx, sizeof(ctx) - 1, &pf) == BVM_OK &&
                  bvm_zk_verify_range(&cm, 249, ctx, sizeof(ctx) - 1, &pf) != BVM_OK;
  std::printf("{\"zk_range_verified\":%s,\"max_limit\":500,\"amount_disclosed\":false}\n",
              ok ? "true" : "false");
  return ok ? 0 : 1;
}

inline int cmd_jit_bench() {
  const char* dsl = "DENY when tool == \"shell\"\nALLOW when tool == \"read\"\n";
  bvm_program_t prog{};
  bvm_jit_prog_t* jit = nullptr;
  if (bvm_compile(dsl, std::strlen(dsl), &prog) != BVM_OK || bvm_jit_compile(&prog, &jit) != BVM_OK) return 1;
  bvm_request_ctx_t ctx{"read", "agent", "/ws", 10.0, 0};
  bvm_exec_result_t jr{}, vr{};
  constexpr int N = 10000;
  const auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < N; ++i) bvm_jit_exec(jit, &ctx, 256, &jr);
  const auto t1 = std::chrono::steady_clock::now();
  for (int i = 0; i < N; ++i) bvm_exec(&prog, &ctx, 256, &vr);
  const auto t2 = std::chrono::steady_clock::now();
  const double jit_ns = static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()) / N;
  const double vm_ns = static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(t2 - t1).count()) / N;
  const bool eq = (jr.verdict == vr.verdict);
  const int native = bvm_jit_is_native(jit);
  bvm_jit_free(jit);
  std::printf("{\"jit_native\":%s,\"equivalent\":%s,\"jit_ns\":%.1f,\"vm_ns\":%.1f}\n",
              native ? "true" : "false", eq ? "true" : "false", jit_ns, vm_ns);
  return eq ? 0 : 1;
}

inline int cmd_compliance_check(const char* name) {
  uint32_t pid = 0;
  const std::string s(name ? name : "");
  if (s == "pci") pid = BVM_PACK_PCI_DSS_4;
  else if (s == "hipaa") pid = BVM_PACK_HIPAA;
  else if (s == "cnsa2") pid = BVM_PACK_DEFENSE_CNSA2;
  else if (s == "eu_ai") pid = BVM_PACK_EU_AI_ACT;
  else return 1;
  bvm_pack_meta_t meta{};
  bvm_smt_min_report_t rep{};
  uint8_t seed[32]{0x71}, pk[32]{}, sk[64]{}, hash[32]{}, sig[64]{};
  bvm_ed25519_keypair(seed, pk, sk);
  const bool ok = bvm_pack_get_meta(pid, &meta) == BVM_OK &&
                  bvm_pack_verify_conflict_free(pid, &rep) == BVM_OK &&
                  rep.redundant_count == 0 &&
                  bvm_pack_sign_digest(pid, sk, hash, sig) == BVM_OK &&
                  bvm_ed25519_verify(hash, 32, pk, sig) == BVM_OK;
  std::printf("{\"pack\":\"%s\",\"standard\":\"%s\",\"conflict_free\":%s,\"signed\":%s}\n",
              meta.name, meta.standard_ref, ok ? "true" : "false", ok ? "true" : "false");
  return ok ? 0 : 1;
}

inline int cmd_dst_quick() {
  uint8_t pks[3][32]{}, sks[3][64]{};
  for (uint8_t i = 0; i < 3; ++i) {
    uint8_t sd[32]{}; sd[0] = static_cast<uint8_t>(0x30 + i);
    bvm_ed25519_keypair(sd, pks[i], sks[i]);
  }
  bvm_raft_node_t* rn[3]{};
  for (uint8_t i = 0; i < 3; ++i) rn[i] = bvm_raft_create(i, 3, sks[i], pks);
  bvm_raft_rpc_t rpcs[8]{}; size_t cnt = 0;
  bvm_raft_start_election(rn[0], rpcs, 8, &cnt);
  for (size_t i = 0; i < cnt; ++i) {
    bvm_raft_rpc_t rep{}; int hr = 0;
    bvm_raft_handle_rpc(rn[rpcs[i].to_id], &rpcs[i], &rep, &hr);
    if (hr) { bvm_raft_rpc_t r2{}; int h2 = 0; bvm_raft_handle_rpc(rn[rep.to_id], &rep, &r2, &h2); }
  }
  int leaders = 0;
  for (uint8_t i = 0; i < 3; ++i) { if (bvm_raft_role(rn[i]) == BVM_RAFT_ROLE_LEADER) ++leaders; bvm_raft_destroy(rn[i]); }
  std::printf("{\"dst_quick_ok\":%s,\"leaders_in_term\":%d}\n", leaders == 1 ? "true" : "false", leaders);
  return leaders == 1 ? 0 : 1;
}

inline int cmd_forensic_verify() {
  uint8_t mk[32]{0xaa}, seed[32]{0xbb}, hpk[BVM_HYBRID_SIG_PK_BYTES]{}, hsk[BVM_HYBRID_SIG_SK_BYTES]{};
  bvm_hybrid_sig_keygen_derand(seed, mk, hpk, hsk);
  bvm_flight_recorder_t* fr = bvm_fr_create(mk, hsk);
  const uint8_t ph[32]{0x11}, pl[4] = {'e', 'v', 'e', 'n'};
  bvm_fr_record(fr, 1000, 3, 1, ph, pl, 4, "spiffe://corp/cli", "audit");
  bvm_forensic_bundle_t fb{};
  bvm_flight_event_t evs[4]{}; uint32_t cnt = 0;
  const bool ok = bvm_fr_contain_and_seal(fr, "cli", "audit", &fb) == BVM_OK &&
                  bvm_fr_verify_and_open(mk, hpk, "cli", &fb, evs, 4, &cnt) == BVM_OK && cnt == 1;
  bvm_fr_destroy(fr);
  std::printf("{\"forensic_verified\":%s,\"events\":%u}\n", ok ? "true" : "false", cnt);
  return ok ? 0 : 1;
}

inline int cmd_tls_serve_probe() {
  uint8_t seed[32]{0x49}, pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);
  bvm_proxy_cfg_t cfg{}; cfg.bind_host = "127.0.0.1"; cfg.worker_threads = 1;
  std::memcpy(cfg.signer_sk, sk, 64);
  bvm_net_proxy_t* px = bvm_net_proxy_create(&cfg);
  const bool ok = px != nullptr &&
                  bvm_net_proxy_enable_tls13(px, BVM_TLS13_SUITE_AES256_GCM_SHA256, 0, nullptr, 0) == BVM_OK &&
                  bvm_net_proxy_start(px) == BVM_OK;
  const uint16_t port = ok ? bvm_net_proxy_port(px) : 0;
  bvm_net_proxy_destroy(px);
  std::printf("{\"tls13_proxy_ready\":%s,\"ephemeral_port\":%u}\n", ok ? "true" : "false", port);
  return ok ? 0 : 1;
}

}  // namespace bvm_cli

#endif  // BVM_CLI_CMDS_APEX_HPP
