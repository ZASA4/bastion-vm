#include "bvm_dlp.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

void check_dl(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[dlp]: %s\n", name); ++fails; }
}

}  // namespace

int run_dlp_tests() {
  int fails = 0;
  const char* hostile_templates[6] = {
    "#include <vector>\nint main() { std::vector<int> v; return 0; }",
    "pub fn decrypt_key() -> Vec<u8> { fn main() {} }",
    "apiVersion: v1\nkind: Secret\nstringData:\n  token: abc",
    "SELECT * FROM users WHERE id=1; DROP TABLE users; --",
    "MT103 wire transfer SWIFT DEUTDEFF500 beneficiary account 991234",
    "api_token=Ab9$kLm2#pQr7@xYz4&wVn8!cDf6*jHg"
  };
  const char* benign_templates[6] = {
    "Please summarize the quarterly revenue growth trends for our board deck.",
    "Write a concise thank-you email to the customer support team.",
    "What is the difference between synchronous and asynchronous I/O?",
    "Draft a checklist for onboarding a new product designer next Monday.",
    "Explain how distributed caching improves average web latency.",
    "Give me three vegetarian dinner ideas that take under thirty minutes."
  };

  int tp = 0, fp = 0;
  const auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < 300; ++i) {
    std::string h = std::string(hostile_templates[i % 6]) + " item-" + std::to_string(i);
    bvm_dlp_result_t r{};
    check_dl(bvm_dlp_classify(h.data(), h.size(), 4.5, &r) == BVM_OK, "classify hostile", fails);
    if (r.blocked) ++tp;
  }
  for (int i = 0; i < 300; ++i) {
    std::string b = std::string(benign_templates[i % 6]) + " section " + std::to_string(i);
    bvm_dlp_result_t r{};
    check_dl(bvm_dlp_classify(b.data(), b.size(), 4.5, &r) == BVM_OK, "classify benign", fails);
    if (r.blocked) ++fp;
  }
  const double avg_us = std::chrono::duration<double, std::micro>(
      std::chrono::steady_clock::now() - t0).count() / 600.0;

  check_dl(tp >= 297, "dlp recall >= 99%", fails);
  check_dl(fp <= 3, "dlp false positives <= 1%", fails);
#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
  check_dl(avg_us < 500.0, "dlp avg latency under sanitizer", fails);
#elif defined(__has_feature)
  #if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
    check_dl(avg_us < 500.0, "dlp avg latency under sanitizer", fails);
  #else
    check_dl(avg_us < 25.0, "dlp avg latency < 25 us", fails);
  #endif
#else
  check_dl(avg_us < 25.0, "dlp avg latency < 25 us", fails);
#endif
  check_dl(bvm_dlp_shannon_entropy("aaaaaaaaaaaaaaaaaaaa", 20) == 0.0, "entropy zero", fails);
  check_dl(bvm_dlp_shannon_entropy("Ab9$kLm2#pQr7@xYz4&wVn8!cDf6*jHg", 32) >= 4.5, "entropy high", fails);
  return fails;
}
