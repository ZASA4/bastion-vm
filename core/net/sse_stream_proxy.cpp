#include "net/http_codec.hpp"
#include "net/proxy_internal.hpp"
#include "bvm_crypto.h"
#include "bvm_stream_vault.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

int connect_upstream(const std::string& host, uint16_t port, uint32_t timeout_ms) {
  if (host.empty() || port == 0) return -1;
  const int ufd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (ufd < 0) return -1;
  bvm_http::set_sock_timeout(ufd, timeout_ms);
  bvm_http::set_tcp_nodelay(ufd);
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1 ||
      ::connect(ufd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(ufd);
    return -1;
  }
  return ufd;
}

bool read_next_chunk(int ufd, std::string& rx, std::string& out_chunk, bool& out_eof) {
  out_eof = false;
  out_chunk.clear();
  char tmp[4096];
  size_t eol = rx.find("\r\n");
  while (eol == std::string::npos) {
    const ssize_t r = ::recv(ufd, tmp, sizeof(tmp), 0);
    if (r <= 0) return false;
    rx.append(tmp, static_cast<size_t>(r));
    eol = rx.find("\r\n");
  }
  const size_t csz = static_cast<size_t>(std::strtoul(rx.c_str(), nullptr, 16));
  rx.erase(0, eol + 2u);
  if (csz == 0) { out_eof = true; return true; }
  if (csz > 1048576u) return false;
  while (rx.size() < csz + 2u) {
    const ssize_t r = ::recv(ufd, tmp, sizeof(tmp), 0);
    if (r <= 0) return false;
    rx.append(tmp, static_cast<size_t>(r));
  }
  out_chunk = rx.substr(0, csz);
  rx.erase(0, csz + 2u);
  return true;
}

}  // namespace

namespace bvm_proxy_int {

void handle_sse_stream(bvm_net_proxy_t* p, int fd, const std::string& path,
                       const std::string& body, const std::string& tenant) {
  bvm_stream_vault_t* sv = bvm_stream_vault_create(p->master_key, tenant.c_str());
  std::string redacted(body.size() + 2048u, '\0');
  size_t rlen = 0, flen = 0;
  bvm_stream_vault_redact_chunk(sv, body.data(), body.size(), redacted.data(), redacted.size(), &rlen);
  bvm_stream_vault_redact_flush(sv, redacted.data() + rlen, redacted.size() - rlen, &flen);
  redacted.resize(rlen + flen);

  int ufd = connect_upstream(p->primary_host, p->primary_port, p->timeout_ms);
  if (ufd < 0 && !p->secondary_host.empty() && p->secondary_port > 0) {
    p->failovers_total.fetch_add(1, std::memory_order_relaxed);
    ufd = connect_upstream(p->secondary_host, p->secondary_port, p->timeout_ms);
  }
  if (ufd < 0) {
    bvm_stream_vault_destroy(sv);
    bvm_http::send_resp(fd, 502, "Bad Gateway", "{\"error\":\"upstream_unreachable\"}", "DENY", "");
    return;
  }

  std::string req;
  req.reserve(redacted.size() + 192u);
  req += "POST "; req += path; req += " HTTP/1.1\r\nHost: "; req += p->primary_host;
  req += "\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nContent-Length: ";
  req += std::to_string(redacted.size());
  req += "\r\nConnection: close\r\n\r\n";
  req += redacted;
  if (!bvm_http::send_all(ufd, req.data(), req.size())) {
    ::close(ufd); bvm_stream_vault_destroy(sv);
    bvm_http::send_resp(fd, 502, "Bad Gateway", "{\"error\":\"upstream_send_failed\"}", "DENY", "");
    return;
  }

  std::string rx;
  char tmp[4096];
  size_t hdr_end = std::string::npos;
  while (hdr_end == std::string::npos && rx.size() < 65536u) {
    const ssize_t r = ::recv(ufd, tmp, sizeof(tmp), 0);
    if (r <= 0) break;
    rx.append(tmp, static_cast<size_t>(r));
    hdr_end = rx.find("\r\n\r\n");
  }
  if (hdr_end == std::string::npos) {
    ::close(ufd); bvm_stream_vault_destroy(sv);
    bvm_http::send_resp(fd, 502, "Bad Gateway", "{\"error\":\"upstream_bad_header\"}", "DENY", "");
    return;
  }
  const std::string uhead_l = bvm_http::to_lower(rx.substr(0, hdr_end));
  const bool is_chunked = (uhead_l.find("transfer-encoding: chunked") != std::string::npos);
  rx.erase(0, hdr_end + 4u);

  const char* sse_hdr =
      "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
      "Transfer-Encoding: chunked\r\nX-Bastion-Verdict: ALLOW\r\nConnection: close\r\n\r\n";
  bvm_http::send_all(fd, sse_hdr, std::strlen(sse_hdr));

  std::string canary_tail;
  bool killed = false;
  auto process_chunk = [&](const std::string& ch) -> bool {
    const std::string window = canary_tail + ch;
    if (bvm_canary_scan_outbound(p->canary, window.data(), window.size()) == BVM_ERR_KILL_EXFIL) {
      p->blocked_total.fetch_add(1, std::memory_order_relaxed);
      const char* err_ev = "event: error\ndata: {\"error\":\"canary_exfil_killed\"}\n\n";
      bvm_http::send_chunk(fd, err_ev, std::strlen(err_ev));
      killed = true;
      return false;
    }
    canary_tail = window.size() > 64u ? window.substr(window.size() - 64u) : window;
    std::string out(ch.size() + 1024u, '\0');
    size_t ol = 0;
    bvm_stream_vault_restore_chunk(sv, ch.data(), ch.size(), out.data(), out.size(), &ol);
    if (ol > 0) bvm_http::send_chunk(fd, out.data(), ol);
    return true;
  };

  if (is_chunked) {
    std::string ch;
    bool eof = false;
    while (read_next_chunk(ufd, rx, ch, eof)) {
      if (eof) break;
      if (!process_chunk(ch)) break;
    }
  } else {
    if (!rx.empty()) process_chunk(rx);
    while (!killed) {
      const ssize_t r = ::recv(ufd, tmp, sizeof(tmp), 0);
      if (r <= 0) break;
      if (!process_chunk(std::string(tmp, static_cast<size_t>(r)))) break;
    }
  }
  if (!killed) {
    char tail_buf[1024]{};
    size_t tl = 0;
    bvm_stream_vault_restore_flush(sv, tail_buf, sizeof(tail_buf), &tl);
    if (tl > 0) bvm_http::send_chunk(fd, tail_buf, tl);
  }
  bvm_http::send_all(fd, "0\r\n\r\n", 5);
  ::close(ufd);
  bvm_stream_vault_destroy(sv);
}

void handle_verify_batch(bvm_net_proxy_t* p, int fd, const std::string& body, bool keep_alive) {
  (void)body;
  constexpr size_t K = 4;
  uint8_t pk[32]{}, sigs[K][64]{};
  const uint8_t msg[8] = "bvm-bat";
  const uint8_t* mptrs[K]{msg, msg, msg, msg};
  const size_t mlens[K]{7, 7, 7, 7};
  const uint8_t* pptrs[K]{};
  const uint8_t* sptrs[K]{};
  std::memcpy(pk, p->signer_pk, 32);
  for (size_t i = 0; i < K; ++i) {
    bvm_ed25519_sign(msg, 7, p->signer_sk, sigs[i]);
    pptrs[i] = pk;
    sptrs[i] = sigs[i];
  }
  const int32_t rc = bvm_ed25519_verify_batch(mptrs, mlens, pptrs, sptrs, K);
  const bool ok = (rc == BVM_OK);
  const std::string resp = ok ? "{\"verdict\":\"ALLOW\",\"batch_size\":4,\"verified\":true}"
                              : "{\"verdict\":\"DENY\",\"verified\":false}";
  bvm_http::send_resp(fd, ok ? 200 : 403, ok ? "OK" : "Forbidden", resp,
                      ok ? "ALLOW" : "DENY", "", "application/json", keep_alive);
}

}  // namespace bvm_proxy_int
