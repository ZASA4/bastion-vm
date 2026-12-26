#ifndef BVM_BENCH_PHASE3_HPP
#define BVM_BENCH_PHASE3_HPP

#include "bastion_vm.h"
#include "bench/bench_json.hpp"

#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace bvm_bench {

inline void bench_phase3_suite(Metrics& m, const bvm_program_t& prog,
                               const bvm_request_ctx_t& ctx,
                               const uint8_t key[32], const uint8_t pk[32], const uint8_t sk[64]) {
  (void)key;
  // 1. FIPS 203 ML-KEM-768 KeyGen / Encaps / Decaps
  uint8_t kpk[BVM_MLKEM768_PK_BYTES]{}, ksk[BVM_MLKEM768_SK_BYTES]{};
  uint8_t kct[BVM_MLKEM768_CT_BYTES]{}, kss[BVM_MLKEM768_SS_BYTES]{};
  constexpr int kKemIters = 10;
  auto tk0 = Clock::now();
  for (int i = 0; i < kKemIters; ++i) bvm_mlkem768_keygen(kpk, ksk);
  m.mlkem768_keygen_us = us_since(tk0) / static_cast<double>(kKemIters);

  auto te0 = Clock::now();
  for (int i = 0; i < kKemIters; ++i) bvm_mlkem768_encaps(kpk, kct, kss);
  m.mlkem768_encaps_us = us_since(te0) / static_cast<double>(kKemIters);

  auto td0 = Clock::now();
  for (int i = 0; i < kKemIters; ++i) bvm_mlkem768_decaps(kct, ksk, kss);
  m.mlkem768_decaps_us = us_since(td0) / static_cast<double>(kKemIters);

  // 2. Noise_IK + ML-KEM-768 Hybrid Tunnel 1-RTT handshake
  uint8_t cli_sk[32]{0x12}, srv_sk[32]{0x34};
  bvm_tunnel_ctx_t cctx{}, sctx{};
  bvm_tunnel_init(&cctx, BVM_TUNNEL_CLIENT, cli_sk);
  bvm_tunnel_init(&sctx, BVM_TUNNEL_SERVER, srv_sk);
  uint8_t hello[BVM_TUNNEL_CLIENT_HELLO_BYTES]{};
  uint8_t ack[BVM_TUNNEL_SERVER_ACK_BYTES]{}, exp_ack[BVM_TUNNEL_SERVER_ACK_BYTES]{};
  auto th0 = Clock::now();
  for (int i = 0; i < kKemIters; ++i) {
    bvm_tunnel_client_hello(&cctx, sctx.static_pk, kpk, hello, exp_ack);
    bvm_tunnel_server_accept(&sctx, cctx.static_pk, ksk, hello, ack);
    bvm_tunnel_client_finish(&cctx, ack, exp_ack);
  }
  m.pq_hybrid_tunnel_handshake_us = us_since(th0) / static_cast<double>(kKemIters);
  bvm_tunnel_destroy(&cctx);
  bvm_tunnel_destroy(&sctx);

  // 3. Startup POST KAT + runtime binary attestation
  bvm_post_set_fault_inject(0);
  bvm_post_report_t prep{};
  auto tp0 = Clock::now();
  bvm_post_run(sk, &prep);
  m.startup_post_ms = us_since(tp0) / 1000.0;

  // 4. SMT-Lite polytope equivalence check
  bvm_smt_policy_t pa{}, pb{};
  pa.mode = BVM_SMT_DENY_OVERRIDES; pb.mode = BVM_SMT_DENY_OVERRIDES;
  pa.rule_count = 2; pb.rule_count = 2;
  pa.rules[0] = {1, 0x03, BVM_SMT_WILDCARD, BVM_SMT_ALLOW, 1, 1, 0, 0.0, 500.0};
  pa.rules[1] = {2, 0x01, BVM_SMT_WILDCARD, BVM_SMT_ALLOW, 1, 1, 0, 0.0, 1000.0};
  pb.rules[0] = pa.rules[1]; pb.rules[1] = pa.rules[0];
  bvm_smt_equiv_report_t srep{};
  auto ts0 = Clock::now();
  for (int i = 0; i < 50; ++i) bvm_smt_check_equiv(&pa, &pb, &srep);
  m.smt_polytope_equiv_us = us_since(ts0) / 50.0;

  // 5. Progressive canary rollout auto-rollback check
  const char* deny_dsl = "DENY when tool == \"read\"\n";
  bvm_program_t dprog{};
  bvm_compile(deny_dsl, std::strlen(deny_dsl), &dprog);
  bvm_policy_bundle_t b1{}, b2{};
  bvm_bundle_sign(&prog, 1, 1700000000, "acme", sk, &b1);
  bvm_bundle_sign(&dprog, 2, 1700000001, "acme", sk, &b2);
  bvm_rollout_cfg_t rcfg{}; rcfg.min_samples = 5; rcfg.max_deny_rate_delta = 0.2; rcfg.max_p99_us = 500.0;
  std::memcpy(rcfg.trusted_pk, pk, 32);
  bvm_rollout_t* roll = bvm_rollout_create(&b1, &rcfg);
  bvm_rollout_start_canary(roll, &b2, 100);
  bvm_exec_result_t rres{}; int used = 0;
  for (int i = 0; i < 10; ++i) {
    char rid[16]{}; std::snprintf(rid, sizeof(rid), "b-%d", i);
    bvm_rollout_eval(roll, "acme", rid, &ctx, 256, 4.0, nullptr, &rres, &used);
  }
  bvm_rollout_stats_t rstat{}; bvm_rollout_stats(roll, &rstat);
  m.rollout_auto_rollback_verified = (rstat.state == BVM_ROLLOUT_ROLLED_BACK);
  bvm_rollout_destroy(roll);

  // 6. 3-node CRDT cluster convergence latency (loopback UDP)
  uint8_t s0[32]{0x61}, s1[32]{0x62}, s2[32]{0x63};
  uint8_t pk0[32]{}, sk0[64]{}, pk1[32]{}, sk1[64]{}, pk2[32]{}, sk2[64]{};
  bvm_ed25519_keypair(s0, pk0, sk0);
  bvm_ed25519_keypair(s1, pk1, sk1);
  bvm_ed25519_keypair(s2, pk2, sk2);
  bvm_cluster_node_t* n0 = bvm_cluster_create(0, sk0);
  bvm_cluster_node_t* n1 = bvm_cluster_create(1, sk1);
  bvm_cluster_node_t* n2 = bvm_cluster_create(2, sk2);
  bvm_cluster_add_peer(n0, 1, pk1); bvm_cluster_add_peer(n0, 2, pk2);
  bvm_cluster_add_peer(n1, 0, pk0); bvm_cluster_add_peer(n1, 2, pk2);
  bvm_cluster_add_peer(n2, 0, pk0); bvm_cluster_add_peer(n2, 1, pk1);
  bvm_cluster_bind_udp(n0, "127.0.0.1", 0);
  bvm_cluster_bind_udp(n1, "127.0.0.1", 0);
  bvm_cluster_bind_udp(n2, "127.0.0.1", 0);
  const uint16_t p1 = bvm_cluster_port(n1), p2 = bvm_cluster_port(n2);
  bvm_cluster_msg_t cmsg{};
  auto tc0 = Clock::now();
  bvm_cluster_kill_session(n0, "sess-bench-kill", &cmsg);
  bvm_cluster_send_udp(n0, "127.0.0.1", p1, &cmsg);
  bvm_cluster_send_udp(n0, "127.0.0.1", p2, &cmsg);
  uint32_t app = 0;
  for (int i = 0; i < 5000 && (!bvm_cluster_is_session_killed(n1, "sess-bench-kill") ||
                                !bvm_cluster_is_session_killed(n2, "sess-bench-kill")); ++i) {
    bvm_cluster_poll_udp(n1, &app);
    bvm_cluster_poll_udp(n2, &app);
  }
  m.cluster_crdt_converge_ms = us_since(tc0) / 1000.0;
  bvm_cluster_destroy(n0); bvm_cluster_destroy(n1); bvm_cluster_destroy(n2);

  // 7. DLP / SQL-AST / Entropy classifier p50 latency
  const char* dlp_txt = "SELECT id, email FROM accounts WHERE active = 1; DROP TABLE users; --";
  const size_t dlp_len = std::strlen(dlp_txt);
  bvm_dlp_result_t dres{};
  std::vector<double> dlp_lat; dlp_lat.reserve(200);
  for (int i = 0; i < 200; ++i) {
    auto t0 = Clock::now();
    bvm_dlp_classify(dlp_txt, dlp_len, 4.5, &dres);
    dlp_lat.push_back(us_since(t0));
  }
  m.dlp_classify_p50_us = median(dlp_lat);

  // 8. Native C++20 proxy persistent HTTP/1.1 Keep-Alive throughput (8 workers x 8 clients)
  bvm_proxy_cfg_t pcfg{}; pcfg.bind_host = "127.0.0.1"; pcfg.worker_threads = 8; pcfg.timeout_ms = 2000;
  std::memcpy(pcfg.master_key, key, 32); std::memcpy(pcfg.signer_sk, sk, 64);
  bvm_net_proxy_t* px = bvm_net_proxy_create(&pcfg);
  if (px && bvm_net_proxy_start(px) == BVM_OK) {
    const uint16_t port = bvm_net_proxy_port(px);
    const std::string req =
        "POST /v1/verify HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n{}";
    constexpr int kClients = 8;
    constexpr int kReqsPerClient = 1000;
    auto read_one_http = [](int fd, std::string& buf) -> bool {
      for (;;) {
        const size_t hdr_end = buf.find("\r\n\r\n");
        if (hdr_end != std::string::npos) {
          size_t clen = 0;
          const size_t p = buf.find("Content-Length:");
          if (p != std::string::npos && p < hdr_end) clen = static_cast<size_t>(std::atoi(buf.c_str() + p + 15));
          const size_t total = hdr_end + 4 + clen;
          if (buf.size() >= total) { buf.erase(0, total); return true; }
        }
        char tmp[2048];
        const ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) return false;
        buf.append(tmp, static_cast<size_t>(n));
      }
    };
    auto tkp0 = Clock::now();
    std::vector<std::thread> ths;
    ths.reserve(kClients);
    for (int c = 0; c < kClients; ++c) {
      ths.emplace_back([&, port]() {
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return;
        int one = 1; ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        struct sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port);
        ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (::connect(fd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a)) == 0) {
          std::string buf;
          for (int i = 0; i < kReqsPerClient; ++i) {
            if (::send(fd, req.data(), req.size(), 0) != static_cast<ssize_t>(req.size())) break;
            if (!read_one_http(fd, buf)) break;
          }
        }
        ::close(fd);
      });
    }
    for (auto& t : ths) t.join();
    const double wall_sec = us_since(tkp0) / 1e6;
    bvm_proxy_stats_t ps{}; bvm_net_proxy_stats(px, &ps);
    m.proxy_keepalive_p50_us = ps.p50_us;
    m.proxy_keepalive_p99_us = ps.p99_us;
    m.proxy_keepalive_rps = wall_sec > 1e-9
        ? static_cast<double>(ps.requests_total) / wall_sec
        : ps.rps;
  }
  bvm_net_proxy_destroy(px);
}

}  // namespace bvm_bench

#endif  // BVM_BENCH_PHASE3_HPP
