#include "bvm_net_proxy.h"
#include "bvm_canary.h"
#include "bvm_crypto.h"
#include "net/http_codec.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace {

void check_ka(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[sse_ka]: %s\n", name); ++fails; }
}

int connect_local(uint16_t port) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  bvm_http::set_tcp_nodelay(fd);
  bvm_http::set_sock_timeout(fd, 3000);
  struct sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
  if (::connect(fd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

std::string read_all_str(int fd) {
  std::string out;
  char tmp[1024];
  for (;;) {
    const ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) break;
    out.append(tmp, static_cast<size_t>(r));
  }
  return out;
}

}  // namespace

int run_sse_keepalive_tests() {
  int fails = 0;
  uint8_t key[32]{0x42}, seed[32]{0x55}, pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);

  // Local loopback chunked SSE upstream reflecting redacted placeholder split across 4 chunks
  const int ulisten = ::socket(AF_INET, SOCK_STREAM, 0);
  int one = 1; ::setsockopt(ulisten, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in ua{}; ua.sin_family = AF_INET; ua.sin_port = 0;
  ::inet_pton(AF_INET, "127.0.0.1", &ua.sin_addr);
  ::bind(ulisten, reinterpret_cast<struct sockaddr*>(&ua), sizeof(ua));
  socklen_t ul = sizeof(ua); ::getsockname(ulisten, reinterpret_cast<struct sockaddr*>(&ua), &ul);
  const uint16_t uport = ntohs(ua.sin_port);
  ::listen(ulisten, 4);

  bvm_canary_engine_t* ref_cn = bvm_canary_create(key, "bvm-net-proxy");
  char real_ctok[64]{};
  bvm_canary_token_visible(ref_cn, real_ctok, sizeof(real_ctok));
  bvm_canary_destroy(ref_cn);
  const std::string ctok_str(real_ctok);
  const size_t chalf = ctok_str.size() / 2u;
  std::atomic<bool> emit_canary{false};
  std::atomic<int> served{0};
  std::thread uth([&]() {
    for (int c = 0; c < 2; ++c) {
      struct pollfd pfd{ulisten, POLLIN, 0};
      if (::poll(&pfd, 1, 3000) <= 0) break;
      const int cfd = ::accept(ulisten, nullptr, nullptr);
      if (cfd < 0) break;
      bvm_http::set_sock_timeout(cfd, 3000);
      std::string hd, bd;
      bvm_http::read_http_msg(cfd, hd, bd, 2000);
      const char* hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
      bvm_http::send_all(cfd, hdr, std::strlen(hdr));
      if (emit_canary.load()) {
        const std::string cmsg = "data: leak " + ctok_str.substr(0, chalf);
        bvm_http::send_chunk(cfd, cmsg.data(), cmsg.size());
        const std::string cmsg2 = ctok_str.substr(chalf) + " tail\n\n";
        bvm_http::send_chunk(cfd, cmsg2.data(), cmsg2.size());
      } else {
        // Extract redacted placeholder (<BVM_SECRET_1>) from request body and split across 4 SSE chunks
        const size_t p0 = bd.find("<BVM_SECRET_");
        const size_t p1 = (p0 != std::string::npos) ? bd.find('>', p0) : std::string::npos;
        const std::string tok = (p0 != std::string::npos && p1 != std::string::npos) ? bd.substr(p0, p1 - p0 + 1) : "OK";
        const size_t q = tok.size() / 4u;
        const std::string c1 = "data: key=" + tok.substr(0, q);
        const std::string c2 = tok.substr(q, q);
        const std::string c3 = tok.substr(q * 2, q);
        const std::string c4 = tok.substr(q * 3) + " done\n\n";
        bvm_http::send_chunk(cfd, c1.data(), c1.size());
        bvm_http::send_chunk(cfd, c2.data(), c2.size());
        bvm_http::send_chunk(cfd, c3.data(), c3.size());
        bvm_http::send_chunk(cfd, c4.data(), c4.size());
      }
      bvm_http::send_all(cfd, "0\r\n\r\n", 5);
      ::close(cfd);
      served.fetch_add(1);
    }
  });

  bvm_proxy_cfg_t cfg{};
  cfg.bind_host = "127.0.0.1";
  cfg.primary_host = "127.0.0.1";
  cfg.primary_port = uport;
  cfg.worker_threads = 2;
  cfg.timeout_ms = 2000;
  std::memcpy(cfg.master_key, key, 32);
  std::memcpy(cfg.signer_sk, sk, 64);
  bvm_net_proxy_t* px = bvm_net_proxy_create(&cfg);
  check_ka(px != nullptr && bvm_net_proxy_start(px) == BVM_OK, "proxy start", fails);
  const uint16_t port = bvm_net_proxy_port(px);

  // 1. 100 Keep-Alive requests on a single reused TCP socket
  const int kfd = connect_local(port);
  check_ka(kfd >= 0, "connect ka", fails);
  std::string rx_buf, hd, bd;
  const std::string req_ka = "POST /v1/verify HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n{}";
  for (int i = 0; i < 100; ++i) {
    check_ka(bvm_http::send_all(kfd, req_ka.data(), req_ka.size()), "ka send", fails);
    check_ka(bvm_http::read_http_msg_buf(kfd, rx_buf, hd, bd, 2000), "ka recv", fails);
    check_ka(hd.find("200 OK") != std::string::npos && hd.find("keep-alive") != std::string::npos, "ka 200 hdr", fails);
    check_ka(hd.find("X-Bastion-Receipt:") != std::string::npos, "ka receipt", fails);
  }
  // Verify native /healthz, /readyz, /metrics, /v1/verify-batch on SAME socket
  const char* gets[3] = {
    "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n",
    "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n",
    "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"
  };
  for (int i = 0; i < 3; ++i) {
    check_ka(bvm_http::send_all(kfd, gets[i], std::strlen(gets[i])), "native get send", fails);
    check_ka(bvm_http::read_http_msg_buf(kfd, rx_buf, hd, bd, 2000), "native get recv", fails);
    check_ka(hd.find("200 OK") != std::string::npos, "native get 200", fails);
  }
  check_ka(bd.find("bvm_requests_total") != std::string::npos, "prometheus metrics", fails);
  const std::string b_req = "POST /v1/verify-batch HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
  bvm_http::send_all(kfd, b_req.data(), b_req.size());
  check_ka(bvm_http::read_http_msg_buf(kfd, rx_buf, hd, bd, 2000), "batch recv", fails);
  check_ka(bd.find("\"verified\":true") != std::string::npos, "batch verified", fails);
  ::close(kfd);

  // 2. Live chunked SSE streaming with secret split across 4 chunks -> 100% restored
  const std::string secret = "sk-live-sse4chunk1234567890";
  const std::string sbody = "{\"model\":\"gpt-4o\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"" + secret + "\"}]}";
  const std::string sreq = "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " +
                           std::to_string(sbody.size()) + "\r\nConnection: close\r\n\r\n" + sbody;
  const int sfd = connect_local(port);
  bvm_http::send_all(sfd, sreq.data(), sreq.size());
  const std::string sresp = read_all_str(sfd);
  ::close(sfd);
  check_ka(sresp.find("Transfer-Encoding: chunked") != std::string::npos, "sse chunked header", fails);
  check_ka(sresp.find(secret) != std::string::npos && sresp.find("<BVM_SECRET_") == std::string::npos &&
           sresp.find("done") != std::string::npos, "sse split secret restored", fails);

  // 3. Mid-stream Canary Kill-Switch abort (token split across 2 SSE chunks)
  emit_canary.store(true);
  const int cfd = connect_local(port);
  bvm_http::send_all(cfd, sreq.data(), sreq.size());
  const std::string cresp = read_all_str(cfd);
  ::close(cfd);
  check_ka(cresp.find("canary_exfil_killed") != std::string::npos &&
           cresp.find(ctok_str) == std::string::npos, "sse mid-stream canary kill", fails);

  uth.join();
  ::close(ulisten);
  bvm_net_proxy_destroy(px);
  return fails;
}
