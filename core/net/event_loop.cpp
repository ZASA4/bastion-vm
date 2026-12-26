#include "net/proxy_internal.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/event.h>
#elif defined(__linux__)
#include <sys/epoll.h>
#endif

namespace {

int create_listen_socket(const std::string& host, uint16_t port, uint16_t& out_port) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  }
  if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(fd, 128) != 0) {
    ::close(fd);
    return -1;
  }
  socklen_t alen = sizeof(addr);
  if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&addr), &alen) != 0) {
    ::close(fd);
    return -1;
  }
  out_port = ntohs(addr.sin_port);
  const int fl = ::fcntl(fd, F_GETFL, 0);
  if (fl >= 0) ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  return fd;
}

void dispatch_fd(bvm_net_proxy_t* p, int cfd) {
  const int fl = ::fcntl(cfd, F_GETFL, 0);
  if (fl >= 0) ::fcntl(cfd, F_SETFL, fl & ~O_NONBLOCK);
  if (p->worker_threads <= 1) {
    if (p->tls13_enabled) bvm_proxy_int::handle_tls13_client(p, cfd);
    else bvm_proxy_int::handle_client_fd(p, cfd);
    return;
  }
  if (!bvm_proxy_int::enqueue_client(p, cfd)) {
    p->overloaded_503.fetch_add(1, std::memory_order_relaxed);
    bvm_proxy_int::send_simple_http(cfd, 503, "Service Unavailable",
                                    "{\"error\":\"queue_saturated\"}", "application/json");
    ::close(cfd);
  }
}

}  // namespace

namespace bvm_proxy_int {

void run_accept_loop(bvm_net_proxy_t* p) {
#if defined(__APPLE__)
  const int kq = ::kqueue();
  if (kq < 0) return;
  struct kevent evs[2]{};
  EV_SET(&evs[0], p->listen_fd, EVFILT_READ, EV_ADD, 0, 0, nullptr);
  EV_SET(&evs[1], p->wake_pipe[0], EVFILT_READ, EV_ADD, 0, 0, nullptr);
  ::kevent(kq, evs, 2, nullptr, 0, nullptr);
  while (p->running.load(std::memory_order_acquire)) {
    struct kevent out[8]{};
    const int n = ::kevent(kq, nullptr, 0, out, 8, nullptr);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < n; ++i) {
      if (static_cast<int>(out[i].ident) == p->wake_pipe[0]) {
        ::close(kq);
        return;
      }
      if (static_cast<int>(out[i].ident) == p->listen_fd) {
        for (;;) {
          const int cfd = ::accept(p->listen_fd, nullptr, nullptr);
          if (cfd < 0) break;
          dispatch_fd(p, cfd);
        }
      }
    }
  }
  ::close(kq);
#elif defined(__linux__)
  const int ep = ::epoll_create1(0);
  if (ep < 0) return;
  struct epoll_event ev{};
  ev.events = EPOLLIN;
  ev.data.fd = p->listen_fd;
  ::epoll_ctl(ep, EPOLL_CTL_ADD, p->listen_fd, &ev);
  ev.data.fd = p->wake_pipe[0];
  ::epoll_ctl(ep, EPOLL_CTL_ADD, p->wake_pipe[0], &ev);
  struct epoll_event out[8]{};
  while (p->running.load(std::memory_order_acquire)) {
    const int n = ::epoll_wait(ep, out, 8, 100);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < n; ++i) {
      if (out[i].data.fd == p->wake_pipe[0]) {
        ::close(ep);
        return;
      }
      if (out[i].data.fd == p->listen_fd) {
        for (;;) {
          const int cfd = ::accept(p->listen_fd, nullptr, nullptr);
          if (cfd < 0) break;
          dispatch_fd(p, cfd);
        }
      }
    }
  }
  ::close(ep);
#endif
}

}  // namespace bvm_proxy_int

extern "C" {

BVM_API bvm_net_proxy_t* bvm_net_proxy_create(const bvm_proxy_cfg_t* cfg) {
  if (cfg == nullptr) return nullptr;
  auto* p = new bvm_net_proxy();
  if (cfg->bind_host != nullptr && cfg->bind_host[0] != '\0') p->bind_host = cfg->bind_host;
  p->bind_port = cfg->bind_port;
  if (cfg->primary_host != nullptr) p->primary_host = cfg->primary_host;
  p->primary_port = cfg->primary_port;
  if (cfg->secondary_host != nullptr) p->secondary_host = cfg->secondary_host;
  p->secondary_port = cfg->secondary_port;
  p->worker_threads = cfg->worker_threads > 0 ? cfg->worker_threads : 1u;
  p->max_queue = cfg->max_queue > 0 ? cfg->max_queue : 128u;
  p->timeout_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : 2000u;
  std::memcpy(p->master_key, cfg->master_key, 32);
  std::memcpy(p->signer_sk, cfg->signer_sk, 64);
  std::memcpy(p->signer_pk, cfg->signer_sk + 32, 32);

  bvm_hierarchy_init(&p->hierarchy);
  bvm_program_t org{};
  const char* dsl = (cfg->org_dsl != nullptr && cfg->org_dsl[0] != '\0')
      ? cfg->org_dsl
      : "DENY when tool == \"shell\"\nALLOW when taint_level <= SECRET\n";
  if (bvm_compile(dsl, std::strlen(dsl), &org) == BVM_OK) {
    bvm_hierarchy_set_tier(&p->hierarchy, BVM_POLICY_TIER_ORG_ROOT, &org);
    bvm_jit_compile(&org, &p->root_jit);
  }
  uint8_t pq_seed[32]{}, mix[45]{};
  std::memcpy(mix, "BVM_HYBRID_PQ", 13);
  std::memcpy(mix + 13, p->signer_pk, 32);
  bvm_sha256(mix, sizeof(mix), pq_seed);
  bvm_hybrid_sig_keygen_derand(p->signer_sk, pq_seed, p->hybrid_pk, p->hybrid_sk);
  p->mcp_guard = bvm_mcp_pin_create(p->signer_pk);
  bvm_ssrf_policy_init(&p->ssrf, 0);
  bvm_temporal_init(&p->temporal);
  bvm_temporal_add_require_between(&p->temporal, "fin_transfer", "quorum_approved", "web_fetch", 60000);
  uint8_t ph[32]{};
  bvm_sha256(reinterpret_cast<const uint8_t*>(dsl), std::strlen(dsl), ph);
  p->cache = bvm_cache_create(p->master_key, ph);
  p->canary = bvm_canary_create(p->master_key, "bvm-net-proxy");
  p->budget = bvm_budget_create();
  return p;
}

BVM_API int32_t bvm_net_proxy_start(bvm_net_proxy_t* p) {
  if (p == nullptr || p->running.load()) return BVM_ERR_INVALID_ARG;
  if (::pipe(p->wake_pipe) != 0) return BVM_ERR_INTERNAL;
  const int wfl = ::fcntl(p->wake_pipe[0], F_GETFL, 0);
  if (wfl >= 0) ::fcntl(p->wake_pipe[0], F_SETFL, wfl | O_NONBLOCK);
  uint16_t bp = 0;
  p->listen_fd = create_listen_socket(p->bind_host, p->bind_port, bp);
  if (p->listen_fd < 0) {
    ::close(p->wake_pipe[0]); ::close(p->wake_pipe[1]);
    p->wake_pipe[0] = p->wake_pipe[1] = -1;
    return BVM_ERR_INTERNAL;
  }
  p->bound_port.store(bp, std::memory_order_release);
  p->start_tp = std::chrono::steady_clock::now();
  p->running.store(true, std::memory_order_release);
  if (p->worker_threads > 1) bvm_proxy_int::start_workers(p);
  p->accept_thread = std::thread(bvm_proxy_int::run_accept_loop, p);
  return BVM_OK;
}

BVM_API uint16_t bvm_net_proxy_port(const bvm_net_proxy_t* p) {
  return p ? p->bound_port.load(std::memory_order_acquire) : 0;
}

BVM_API void bvm_net_proxy_stop(bvm_net_proxy_t* p) {
  if (p == nullptr || !p->running.exchange(false)) return;
  if (p->wake_pipe[1] >= 0) {
    const char b = 1;
    const ssize_t ignored = ::write(p->wake_pipe[1], &b, 1);
    (void)ignored;
  }
  if (p->accept_thread.joinable()) p->accept_thread.join();
  if (p->worker_threads > 1) bvm_proxy_int::stop_workers(p);
  if (p->listen_fd >= 0) { ::close(p->listen_fd); p->listen_fd = -1; }
  if (p->wake_pipe[0] >= 0) { ::close(p->wake_pipe[0]); p->wake_pipe[0] = -1; }
  if (p->wake_pipe[1] >= 0) { ::close(p->wake_pipe[1]); p->wake_pipe[1] = -1; }
}

BVM_API void bvm_net_proxy_destroy(bvm_net_proxy_t* p) {
  if (p == nullptr) return;
  bvm_net_proxy_stop(p);
  bvm_cache_destroy(p->cache);
  bvm_canary_destroy(p->canary);
  bvm_budget_destroy(p->budget);
  bvm_mcp_pin_destroy(p->mcp_guard);
  bvm_jit_free(p->root_jit);
  bvm_secure_zero(p->hybrid_sk, sizeof(p->hybrid_sk));
  bvm_secure_zero(p->master_key, sizeof(p->master_key));
  bvm_secure_zero(p->signer_sk, sizeof(p->signer_sk));
  delete p;
}

}  // extern "C"
