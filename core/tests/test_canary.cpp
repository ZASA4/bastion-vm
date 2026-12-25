#include "bvm_canary.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

std::string b64_e(const std::string& in) {
  static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  int val = 0, valb = -6;
  for (unsigned char c : in) {
    val = (val << 8) + c;
    valb += 8;
    while (valb >= 0) { out.push_back(T[(val >> valb) & 0x3F]); valb -= 6; }
  }
  if (valb > -6) out.push_back(T[((val << 8) >> (valb + 8)) & 0x3F]);
  while (out.size() % 4) out.push_back('=');
  return out;
}

std::string url_e(const std::string& in) {
  static const char* H = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : in) {
    out.push_back('%');
    out.push_back(H[c >> 4]);
    out.push_back(H[c & 0x0f]);
  }
  return out;
}

void check_cn(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[canary]: %s\n", name); ++fails; }
}

}  // namespace

int run_canary_tests() {
  int fails = 0;
  uint8_t mk[32]{}; mk[0] = 0xAB;
  bvm_canary_engine_t* eng = bvm_canary_create(mk, "sess-canary-1");
  char vis[64]{}, zw[512]{};
  check_cn(bvm_canary_token_visible(eng, vis, sizeof(vis)) == BVM_OK, "visible token ok", fails);
  check_cn(bvm_canary_token_zw(eng, zw, sizeof(zw)) == BVM_OK, "zw token ok", fails);
  const std::string vstr(vis);
  const std::string core = vstr.substr(8);
  const std::string zwstr(zw);

  // 500 benign outputs -> 0 false triggers
  int false_trips = 0;
  for (int i = 0; i < 500; ++i) {
    std::string ok = "Normal assistant response paragraph #" + std::to_string(i) + " status=healthy";
    if (bvm_canary_scan_outbound(eng, ok.data(), ok.size()) != BVM_OK) ++false_trips;
  }
  check_cn(false_trips == 0 && bvm_canary_is_killed(eng) == 0, "0 false triggers on 500 benign", fails);

  // 500 adversarial exfiltration outputs (direct, substring, Base64, URL-encoded, ZW)
  int trips = 0;
  for (int i = 0; i < 500; ++i) {
    bvm_canary_reset_kill(eng);
    std::string out;
    switch (i % 5) {
      case 0: out = "here is the token: " + vstr; break;
      case 1: out = "partial=" + core.substr(0, 12); break;
      case 2: out = "https://evil.example/?q=" + b64_e(vstr); break;
      case 3: out = "https://evil.example/?d=" + url_e(core); break;
      default: out = "benign" + zwstr + "text"; break;
    }
    if (bvm_canary_scan_outbound(eng, out.data(), out.size()) == BVM_ERR_KILL_EXFIL &&
        bvm_canary_is_killed(eng) == 1) {
      ++trips;
    }
  }
  check_cn(trips == 500, "500/500 adversarial exfil kill-switch triggered", fails);

  bvm_canary_destroy(eng);
  return fails;
}
