#ifndef BVM_PROXY_INTERNAL_HPP
#define BVM_PROXY_INTERNAL_HPP

#include "bvm_budget.h"
#include "bvm_cache.h"
#include "bvm_canary.h"
#include "bvm_crypto.h"
#include "bvm_hierarchy.h"
#include "bvm_jit.h"
#include "bvm_mcp_pin.h"
#include "bvm_mldsa.h"
#include "bvm_net_proxy.h"
#include "bvm_ssrf.h"
#include "bvm_temporal.h"
#include "bvm_tls13.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

struct bvm_net_proxy {
  std::string bind_host = "127.0.0.1";
  uint16_t bind_port = 0;
  std::string primary_host;
  uint16_t primary_port = 0;
  std::string secondary_host;
  uint16_t secondary_port = 0;
  uint32_t worker_threads = 1;
  uint32_t max_queue = 128;
  uint32_t timeout_ms = 2000;
  uint8_t master_key[32]{};
  uint8_t signer_sk[64]{};
  uint8_t signer_pk[32]{};
  uint8_t hybrid_sk[BVM_HYBRID_SIG_SK_BYTES]{};
  uint8_t hybrid_pk[BVM_HYBRID_SIG_PK_BYTES]{};

  bvm_hierarchy_t hierarchy{};
  bvm_jit_prog_t* root_jit = nullptr;
  bvm_ssrf_policy_t ssrf{};
  bvm_cache_t* cache = nullptr;
  bvm_canary_engine_t* canary = nullptr;
  bvm_budget_engine_t* budget = nullptr;
  bvm_mcp_pin_guard_t* mcp_guard = nullptr;
  std::mutex state_mu;
  bvm_temporal_engine_t temporal{};

  bool auth_enabled = false;
  uint32_t auth_alg = 0;
  std::vector<uint8_t> auth_key;
  std::string auth_iss;
  std::string auth_aud;

  bool tls13_enabled = false;
  bvm_tls13_cfg_t tls_cfg{};

  int listen_fd = -1;
  int wake_pipe[2]{-1, -1};
  std::atomic<bool> running{false};
  std::atomic<uint16_t> bound_port{0};
  std::thread accept_thread;

  std::mutex q_mu;
  std::condition_variable q_cv;
  std::deque<int> client_q;
  std::vector<std::thread> workers;

  std::atomic<uint64_t> req_total{0};
  std::atomic<uint64_t> blocked_total{0};
  std::atomic<uint64_t> failovers_total{0};
  std::atomic<uint64_t> cache_hits{0};
  std::atomic<uint64_t> overloaded_503{0};
  std::atomic<int> post_ok{-1};
  std::chrono::steady_clock::time_point start_tp{};
  static constexpr size_t kLatRing = 1024;
  std::atomic<uint64_t> lat_idx{0};
  std::atomic<uint64_t> lat_ns[kLatRing]{};
};

namespace bvm_proxy_int {
void handle_client_fd(bvm_net_proxy_t* p, int fd);
void handle_tls13_client(bvm_net_proxy_t* p, int fd);
void handle_sse_stream(bvm_net_proxy_t* p, int fd, const std::string& path,
                       const std::string& body, const std::string& tenant);
void handle_verify_batch(bvm_net_proxy_t* p, int fd, const std::string& body, bool keep_alive);
void handle_ws_realtime(bvm_net_proxy_t* p, int fd, const std::string& head);
void handle_mcp_request(bvm_net_proxy_t* p, int fd, const std::string& body,
                        const std::string& head, bool keep_alive);
bool handle_gold_route(bvm_net_proxy_t* p, int fd, std::string_view method,
                       std::string_view path, std::string_view body,
                       std::string_view req_head, bool keep_alive);
bool check_proxy_auth(const bvm_net_proxy_t* p, const std::string& head);
bool check_proxy_auth_sv(const bvm_net_proxy_t* p, std::string_view head);
void send_signed_resp_fast(const bvm_net_proxy_t* p, int fd, int code, const char* reason,
                           std::string_view body, const char* verdict, bool keep_alive);
bool check_ast_body(const std::string& body, const char*& out_err);
void send_signed_resp(const bvm_net_proxy_t* p, int fd, int code, const char* reason,
                      const std::string& body, const std::string& verdict,
                      const std::string& req_head, bool keep_alive);
void send_simple_http(int fd, int code, const char* reason, const char* body, const char* ctype);
void record_latency_ns(bvm_net_proxy_t* p, uint64_t ns);
void run_accept_loop(bvm_net_proxy_t* p);
void start_workers(bvm_net_proxy_t* p);
void stop_workers(bvm_net_proxy_t* p);
bool enqueue_client(bvm_net_proxy_t* p, int fd);
}  // namespace bvm_proxy_int

#endif  // BVM_PROXY_INTERNAL_HPP