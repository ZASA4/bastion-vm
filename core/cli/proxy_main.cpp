#include "bastion_vm.h"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

namespace {
std::atomic<bool> g_stop{false};
void on_sig(int) { g_stop.store(true); }
}  // namespace

int main(int argc, char** argv) {
  std::string bind_host = "127.0.0.1";
  uint16_t port = 8787;
  std::string primary_host = "127.0.0.1";
  uint16_t primary_port = 11434;
  std::string secondary_host;
  uint16_t secondary_port = 0;
  uint16_t workers = 4;

  for (int i = 1; i < argc; ++i) {
    const std::string a(argv[i]);
    if (a == "--version") {
      std::printf("bastion-proxy v%s\n", bvm_version());
      return 0;
    }
    if (a == "--bind" && i + 1 < argc) bind_host = argv[++i];
    else if (a == "--port" && i + 1 < argc) port = static_cast<uint16_t>(std::atoi(argv[++i]));
    else if (a == "--upstream-host" && i + 1 < argc) primary_host = argv[++i];
    else if (a == "--upstream-port" && i + 1 < argc) primary_port = static_cast<uint16_t>(std::atoi(argv[++i]));
    else if (a == "--secondary-host" && i + 1 < argc) secondary_host = argv[++i];
    else if (a == "--secondary-port" && i + 1 < argc) secondary_port = static_cast<uint16_t>(std::atoi(argv[++i]));
    else if (a == "--workers" && i + 1 < argc) workers = static_cast<uint16_t>(std::atoi(argv[++i]));
  }

  uint8_t seed[32]{}, pk[32]{}, sk[64]{}, mkey[32]{};
  bvm_random_bytes(seed, 32);
  bvm_random_bytes(mkey, 32);
  bvm_ed25519_keypair(seed, pk, sk);

  bvm_proxy_cfg_t cfg{};
  cfg.bind_host = bind_host.c_str();
  cfg.bind_port = port;
  cfg.primary_host = primary_host.c_str();
  cfg.primary_port = primary_port;
  cfg.secondary_host = secondary_host.empty() ? nullptr : secondary_host.c_str();
  cfg.secondary_port = secondary_port;
  cfg.worker_threads = workers;
  cfg.timeout_ms = 5000;
  std::memcpy(cfg.master_key, mkey, 32);
  std::memcpy(cfg.signer_sk, sk, 64);

  bvm_net_proxy_t* px = bvm_net_proxy_create(&cfg);
  if (px == nullptr || bvm_net_proxy_start(px) != BVM_OK) {
    std::fprintf(stderr, "bastion-proxy failed to start on %s:%u\n", bind_host.c_str(), port);
    bvm_net_proxy_destroy(px);
    return 1;
  }
  std::signal(SIGINT, on_sig);
  std::signal(SIGTERM, on_sig);
  std::printf("bastion-proxy v%s listening on %s:%u (workers=%u)\n",
              bvm_version(), bind_host.c_str(), bvm_net_proxy_port(px), workers);
  std::fflush(stdout);
  while (!g_stop.load()) ::usleep(100000);
  bvm_net_proxy_destroy(px);
  bvm_secure_zero(seed, 32);
  bvm_secure_zero(sk, 64);
  bvm_secure_zero(mkey, 32);
  return 0;
}
