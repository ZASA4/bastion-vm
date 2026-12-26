#include "net/proxy_internal.hpp"

#include <unistd.h>

namespace bvm_proxy_int {

void start_workers(bvm_net_proxy_t* p) {
  p->workers.clear();
  for (uint32_t i = 0; i < p->worker_threads; ++i) {
    p->workers.emplace_back([p]() {
      for (;;) {
        int cfd = -1;
        {
          std::unique_lock<std::mutex> lk(p->q_mu);
          p->q_cv.wait(lk, [p]() { return !p->client_q.empty() || !p->running.load(std::memory_order_acquire); });
          if (p->client_q.empty()) return;
          cfd = p->client_q.front();
          p->client_q.pop_front();
        }
        if (p->tls13_enabled) handle_tls13_client(p, cfd);
        else handle_client_fd(p, cfd);
      }
    });
  }
}

void stop_workers(bvm_net_proxy_t* p) {
  {
    std::lock_guard<std::mutex> lk(p->q_mu);
    p->q_cv.notify_all();
  }
  for (auto& w : p->workers) {
    if (w.joinable()) w.join();
  }
  p->workers.clear();
  std::lock_guard<std::mutex> lk(p->q_mu);
  while (!p->client_q.empty()) {
    ::close(p->client_q.front());
    p->client_q.pop_front();
  }
}

bool enqueue_client(bvm_net_proxy_t* p, int fd) {
  {
    std::lock_guard<std::mutex> lk(p->q_mu);
    if (p->client_q.size() >= p->max_queue) return false;
    p->client_q.push_back(fd);
  }
  p->q_cv.notify_one();
  return true;
}

}  // namespace bvm_proxy_int
