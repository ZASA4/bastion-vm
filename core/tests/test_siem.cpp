#include "bvm_siem.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

namespace {

void check_si(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[siem]: %s\n", name); ++fails; }
}

}  // namespace

int run_siem_tests() {
  int fails = 0;
  bvm_siem_event_t ev{};
  ev.timestamp_epoch = 1700000000;
  ev.severity = 9;
  ev.verdict = 1;  // DENY
  std::strncpy(ev.tenant, "acme\r\nFAKE=1", 47);
  std::strncpy(ev.event_id, "evt-1", 47);
  std::strncpy(ev.rule, "ssrf|override", 63);
  std::strncpy(ev.tool, "http_fetch", 47);
  std::strncpy(ev.message, "blocked\r\n<13>1 forged\nmsg=x=y", 255);

  char cef[1024]{}, otlp[1280]{};
  size_t cl = 0, ol = 0;
  check_si(bvm_siem_format_cef_rfc5424(&ev, cef, sizeof(cef), &cl) == BVM_OK, "cef ok", fails);
  check_si(std::strstr(cef, "CEF:0|BastionVM|EnterpriseAppliance|1.0.0|") != nullptr, "cef header", fails);
  check_si(std::strchr(cef, '\r') == nullptr && std::strchr(cef, '\n') == nullptr, "cef crlf escaped", fails);
  check_si(std::strstr(cef, "ssrf\\|override") != nullptr, "cef pipe escaped", fails);

  check_si(bvm_siem_format_otlp_json(&ev, otlp, sizeof(otlp), &ol) == BVM_OK, "otlp ok", fails);
  check_si(std::strstr(otlp, "\"resourceLogs\"") != nullptr, "otlp root", fails);
  check_si(std::strchr(otlp, '\r') == nullptr && std::strchr(otlp, '\n') == nullptr, "otlp crlf escaped", fails);

  const uint8_t secret[32]{0xaa, 0xbb};
  char sig1[80]{}, sig2[80]{};
  check_si(bvm_siem_sign_webhook(secret, otlp, ol, sig1) == BVM_OK, "webhook sign", fails);
  check_si(std::strncmp(sig1, "sha256=", 7) == 0 && std::strlen(sig1) == 71, "webhook header format", fails);
  otlp[0] ^= 1;
  bvm_siem_sign_webhook(secret, otlp, ol, sig2);
  check_si(std::strcmp(sig1, sig2) != 0, "webhook tamper changes hmac", fails);

  // Concurrent lock-free MPMC ring queue test under TSan.
  bvm_siem_queue_t* q = bvm_siem_queue_create();
  std::atomic<int> consumed{0};
  std::vector<std::thread> prod, cons;
  for (int t = 0; t < 4; ++t) {
    prod.emplace_back([&]() {
      for (int i = 0; i < 40; ++i) bvm_siem_queue_push(q, &ev);
    });
    cons.emplace_back([&]() {
      bvm_siem_event_t out{};
      for (int i = 0; i < 40; ++i) {
        if (bvm_siem_queue_pop(q, &out) == BVM_OK) consumed.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  for (auto& th : prod) th.join();
  for (auto& th : cons) th.join();
  bvm_siem_event_t drain{};
  while (bvm_siem_queue_pop(q, &drain) == BVM_OK) consumed.fetch_add(1, std::memory_order_relaxed);
  check_si(consumed.load() + static_cast<int>(bvm_siem_queue_dropped(q)) == 160,
           "siem queue exact conservation", fails);
  bvm_siem_queue_destroy(q);
  return fails;
}
