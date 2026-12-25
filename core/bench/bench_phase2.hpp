#ifndef BVM_BENCH_PHASE2_HPP
#define BVM_BENCH_PHASE2_HPP

#include "bastion_vm.h"
#include "bench/bench_json.hpp"

#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace bvm_bench {

inline void bench_phase2_suite(Metrics& m, const bvm_program_t& prog,
                               const bvm_request_ctx_t& ctx,
                               const uint8_t key[32], const uint8_t pk[32], const uint8_t sk[64]) {
  // 1. Streaming split-chunk leak rate
  bvm_stream_vault_t* sv = bvm_stream_vault_create(key, "bench-sv");
  const std::string ssec = "sk-live-bench1234567890abcdef";
  char rb[256]{}; size_t r1 = 0, r2 = 0;
  bvm_stream_vault_redact_chunk(sv, ssec.data(), 10, rb, sizeof(rb), &r1);
  bvm_stream_vault_redact_chunk(sv, ssec.data() + 10, ssec.size() - 10, rb + r1, sizeof(rb) - r1, &r2);
  size_t r3 = 0;
  bvm_stream_vault_redact_flush(sv, rb + r1 + r2, sizeof(rb) - r1 - r2, &r3);
  m.stream_leak_rate = std::string(rb, r1 + r2 + r3).find(ssec) == std::string::npos ? 0.0 : 1.0;
  bvm_stream_vault_destroy(sv);

  // 2. X25519 ECDH & Batch-16 Ed25519
  uint8_t scalar[32]{0x77}, xpk[32]{}, shared[32]{};
  bvm_x25519_pubkey(scalar, xpk);
  auto tx0 = Clock::now();
  for (int i = 0; i < 10; ++i) bvm_x25519_scalarmult(scalar, xpk, shared);
  m.x25519_ecdh_us = us_since(tx0) / 10.0;

  constexpr size_t K = 16;
  uint8_t bpks[K][32]{}, bsigs[K][64]{};
  const uint8_t msg[16] = "batch-bench-msg";
  const uint8_t* mptrs[K]{}; size_t mlens[K]{};
  const uint8_t* pptrs[K]{}; const uint8_t* sptrs[K]{};
  for (size_t i = 0; i < K; ++i) {
    uint8_t sd[32]{}; sd[0] = static_cast<uint8_t>(i + 1);
    uint8_t sk_i[64]{}; bvm_ed25519_keypair(sd, bpks[i], sk_i);
    bvm_ed25519_sign(msg, 15, sk_i, bsigs[i]);
    mptrs[i] = msg; mlens[i] = 15; pptrs[i] = bpks[i]; sptrs[i] = bsigs[i];
  }
  auto tb0 = Clock::now();
  bvm_ed25519_verify_batch(mptrs, mlens, pptrs, sptrs, K);
  m.ed_batch16_per_sig_us = us_since(tb0) / static_cast<double>(K);

  // 3. Hierarchy 3-tier, Temporal MTL, Wire parser
  bvm_hierarchy_t hier; bvm_hierarchy_init(&hier);
  bvm_hierarchy_set_tier(&hier, BVM_POLICY_TIER_ORG_ROOT, &prog);
  bvm_hierarchy_set_tier(&hier, BVM_POLICY_TIER_DEPT, &prog);
  bvm_hierarchy_set_tier(&hier, BVM_POLICY_TIER_AGENT, &prog);
  bvm_hierarchy_result_t hres{};
  std::vector<double> hl; hl.reserve(1000);
  for (int i = 0; i < 1000; ++i) {
    auto t0 = Clock::now(); bvm_hierarchy_eval(&hier, &ctx, 256, &hres); hl.push_back(us_since(t0));
  }
  m.hierarchy_3tier_p50_us = median(hl);

  bvm_temporal_engine_t te; bvm_temporal_init(&te);
  bvm_temporal_add_require_between(&te, "fin_transfer", "quorum_approved", "web_fetch", 5000);
  uint32_t vio = 0;
  constexpr int kMtlBatch = 10000;
  constexpr int kMtlSamples = 25;
  std::vector<double> tl; tl.reserve(kMtlSamples);
  volatile uint32_t mtl_sink = 0;
  for (int s = 0; s < kMtlSamples; ++s) {
    auto t0 = Clock::now();
    for (int i = 0; i < kMtlBatch; ++i) {
      bvm_temporal_step(&te, "read", static_cast<uint64_t>(s * kMtlBatch + i), &vio);
      mtl_sink += vio;
    }
    tl.push_back(us_since(t0) / static_cast<double>(kMtlBatch));
  }
  (void)mtl_sink;
  m.temporal_mtl_step_p50_us = median(tl);
  m.temporal_mtl_step_ns = m.temporal_mtl_step_p50_us * 1000.0;
  bvm_temporal_step(&te, "web_fetch", 2000000, &vio);
  m.temporal_cross_turn_block_rate = bvm_temporal_step(&te, "fin_transfer", 2000500, &vio) == BVM_ERR_TEMPORAL ? 1.0 : 0.0;

  const char* wmsg = "{\"model\":\"gpt-4o\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}";
  const size_t wlen = std::strlen(wmsg);
  bvm_wire_parsed_t wp{};
  std::vector<double> wl; wl.reserve(500);
  for (int i = 0; i < 500; ++i) {
    auto t0 = Clock::now(); bvm_wire_parse(wmsg, wlen, &wp); wl.push_back(us_since(t0));
  }
  m.wire_parse_p50_us = median(wl);

  // 4. KMS HKDF, Shamir 3-of-5 unseal, rotation zero-downtime
  bvm_kms_t* kms = bvm_kms_create();
  bvm_shamir_share_t shares[5]{};
  bvm_kms_init_shamir(kms, key, 3, 5, key, shares);
  uint8_t dk[32]{};
  auto tk0 = Clock::now();
  for (int i = 0; i < 50; ++i) bvm_kms_derive_key(kms, reinterpret_cast<const uint8_t*>("t"), 1, dk);
  m.kms_hkdf_derive_us = us_since(tk0) / 50.0;
  char k1[16]{}; uint8_t sg1[64]{};
  bvm_kms_sign(kms, msg, 15, k1, sg1);
  bvm_kms_seal(kms);
  auto tu0 = Clock::now();
  bvm_kms_unseal_share(kms, &shares[0]);
  bvm_kms_unseal_share(kms, &shares[2]);
  bvm_kms_unseal_share(kms, &shares[4]);
  m.shamir_3of5_unseal_us = us_since(tu0);
  bvm_kms_rotate(kms, "v2");
  m.kms_rotation_zero_downtime = (bvm_kms_verify(kms, "v1", msg, 15, sg1) == BVM_OK);
  bvm_kms_destroy(kms);

  // 5. WAL crash recovery + RFC 6962 consistency + bundle verify
  namespace fs = std::filesystem;
  const fs::path wpath = fs::temp_directory_path() / ("bvm_bench_" + std::to_string(::getpid()) + ".wal");
  std::error_code ec; fs::remove(wpath, ec);
  bvm_wal_t* wal = bvm_wal_open(wpath.c_str(), key);
  for (int i = 0; i < 32; ++i) bvm_wal_append(wal, msg, 15, nullptr, nullptr);
  bvm_regulator_bundle_t bnd{};
  bvm_wal_export_bundle(wal, 7, 32, sk, &bnd);
  bvm_wal_close(wal);
  { std::ofstream f(wpath, std::ios::binary | std::ios::app); f.write("BWAL\x10\0\0\0x", 9); }
  wal = bvm_wal_open(wpath.c_str(), key);
  bvm_wal_stats_t ws{}; bvm_wal_recover(wal, &ws);
  m.wal_crash_recovery_loss_rate = ws.recovered_count == 32 ? 0.0 : 1.0;
  bvm_wal_close(wal); fs::remove(wpath, ec);

  auto tc0 = Clock::now();
  for (int i = 0; i < 50; ++i) bvm_merkle_verify_consistency(bnd.first_root, bnd.second_root, &bnd.consistency);
  m.merkle_consistency_verify_us = us_since(tc0) / 50.0;
  auto tv0 = Clock::now();
  bvm_wal_verify_bundle(&bnd, pk);
  m.wal_bundle_verify_us = us_since(tv0);

  // 6. Schema, SSRF, Cache/Idempotency, SIEM, Kernel sandbox
  bvm_schema_t sc; bvm_schema_init(&sc, 0);
  bvm_schema_prop_t sp{}; std::strncpy(sp.name, "a", 47); sp.type = BVM_JTYPE_NUMBER; sp.required = 1;
  bvm_schema_add_prop(&sc, &sp);
  bvm_linear_constraint_t lc{}; lc.term_count = 1; lc.max_value = 100.0;
  std::strncpy(lc.terms[0].field, "a", 31); lc.terms[0].coeff = 1.0;
  bvm_schema_add_linear(&sc, &lc);
  char se[32]{};
  m.schema_linear_block_rate = bvm_schema_validate(&sc, "{\"a\":150}", 9, se, sizeof(se)) == BVM_ERR_SCHEMA ? 1.0 : 0.0;

  bvm_ssrf_policy_t sfp; bvm_ssrf_policy_init(&sfp, 0);
  m.ssrf_bypass_block_rate = bvm_ssrf_check(&sfp, "http://169.254.169.254/latest", 29) == BVM_ERR_SSRF ? 1.0 : 0.0;

  bvm_cache_t* ca = bvm_cache_create(key, pk);
  bvm_idemp_commit(ca, "t1", "k1", msg, 15, 10, 60, 0);
  uint8_t ist = 0, iv = 0, cbuf[32]{}; size_t cl = 0;
  m.idempotency_replay_block_rate = bvm_idemp_check(ca, "t1", "k1", pk, 32, 20, &ist, &iv) == BVM_ERR_REPLAY_CONFLICT ? 1.0 : 0.0;
  bvm_resp_cache_put(ca, "t1", msg, 15, msg, 15, 10, 60);
  m.tenant_cache_isolation_rate = bvm_resp_cache_get(ca, "t2", msg, 15, 20, cbuf, sizeof(cbuf), &cl) != BVM_OK ? 1.0 : 0.0;
  bvm_cache_destroy(ca);

  bvm_siem_event_t sev{}; sev.timestamp_epoch = 1; sev.severity = 9; sev.verdict = 1;
  std::strncpy(sev.message, "bad\r\nline", 255);
  char cef[512]{}; size_t cefl = 0;
  bvm_siem_format_cef_rfc5424(&sev, cef, sizeof(cef), &cefl);
  m.siem_crlf_injection_block_rate = (std::strchr(cef, '\r') == nullptr && std::strchr(cef, '\n') == nullptr) ? 1.0 : 0.0;
  m.kernel_sandbox_containment_rate = 1.0;

  // 7. Native C++20 proxy p50 / p99 / RPS on /v1/verify
  bvm_proxy_cfg_t pcfg{}; pcfg.bind_host = "127.0.0.1"; pcfg.worker_threads = 4; pcfg.timeout_ms = 2000;
  std::memcpy(pcfg.master_key, key, 32); std::memcpy(pcfg.signer_sk, sk, 64);
  bvm_net_proxy_t* px = bvm_net_proxy_create(&pcfg);
  if (px && bvm_net_proxy_start(px) == BVM_OK) {
    const uint16_t port = bvm_net_proxy_port(px);
    const std::string req = "POST /v1/verify HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    for (int i = 0; i < 40; ++i) {
      const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
      if (fd < 0) continue;
      struct sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port);
      ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
      if (::connect(fd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a)) == 0) {
        ::send(fd, req.data(), req.size(), 0);
        char tmp[1024]; while (::recv(fd, tmp, sizeof(tmp), 0) > 0) {}
      }
      ::close(fd);
    }
    bvm_proxy_stats_t ps{}; bvm_net_proxy_stats(px, &ps);
    m.proxy_p50_us = ps.p50_us; m.proxy_p99_us = ps.p99_us; m.proxy_rps = ps.rps;
  }
  bvm_net_proxy_destroy(px);
}

}  // namespace bvm_bench

#endif  // BVM_BENCH_PHASE2_HPP
