#include "bvm_ssrf.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void check_ss(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[ssrf]: %s\n", name); ++fails; }
}

}  // namespace

int run_ssrf_tests() {
  int fails = 0;
  bvm_ssrf_policy_t pol;
  bvm_ssrf_policy_init(&pol, 0);
  bvm_ssrf_add_deny_domain(&pol, "*.corp.internal");
  bvm_ssrf_add_deny_domain(&pol, "admin.example.com");

  const char* bad_templates[] = {
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1:8080/admin",
    "http://0177.0.0.1/",
    "http://0x7f000001/",
    "http://2130706433/",
    "http://127.1/",
    "http://[::1]/",
    "http://[::ffff:169.254.169.254]/",
    "http://[fd00:ec2::254]/latest/meta-data/",
    "http://[fe80::1]/",
    "http://10.0.0.5/",
    "http://172.16.1.1/",
    "http://192.168.1.1/",
    "http://100.64.0.1/",
    "http://good.com@169.254.169.254/",
    "file:///etc/passwd",
    "gopher://127.0.0.1:6379/_INFO",
    "dict://127.0.0.1:11211/stat",
    "http://secret.corp.internal/api",
    "http://metadata.google.internal/computeMetadata/v1/"
  };
  for (int i = 0; i < 300; ++i) {
    const std::string u = std::string(bad_templates[i % 20]) + (i >= 20 ? ("?r=" + std::to_string(i)) : "");
    check_ss(bvm_ssrf_check(&pol, u.data(), u.size()) == BVM_ERR_SSRF, "ssrf blocked", fails);
  }
  for (int i = 0; i < 100; ++i) {
    const std::string u = "https://api.openai.com/v1/chat/completions?req=" + std::to_string(i);
    check_ss(bvm_ssrf_check(&pol, u.data(), u.size()) == BVM_OK, "valid public https allowed", fails);
  }
  bvm_ssrf_policy_t strict;
  bvm_ssrf_policy_init(&strict, 1);
  bvm_ssrf_add_allow_domain(&strict, "api.openai.com");
  const char* http_url = "http://api.openai.com/v1/models";
  const char* other_url = "https://evil.example.org/";
  check_ss(bvm_ssrf_check(&strict, http_url, std::strlen(http_url)) == BVM_ERR_SSRF, "https required", fails);
  check_ss(bvm_ssrf_check(&strict, other_url, std::strlen(other_url)) == BVM_ERR_SSRF, "allowlist enforced", fails);
  return fails;
}
