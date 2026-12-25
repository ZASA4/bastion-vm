#include "bvm_ssrf.h"

#include <arpa/inet.h>
#include <cctype>
#include <cstring>

namespace {

inline char lowc(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

inline bool ieq(const char* a, size_t alen, const char* b) {
  const size_t blen = std::strlen(b);
  if (alen != blen) return false;
  for (size_t i = 0; i < alen; ++i) {
    if (lowc(a[i]) != lowc(b[i])) return false;
  }
  return true;
}

inline void copy_lower(char dst[BVM_SSRF_DOMAIN_LEN], const char* src) {
  std::memset(dst, 0, BVM_SSRF_DOMAIN_LEN);
  if (src == nullptr) return;
  size_t i = 0;
  for (; i + 1 < BVM_SSRF_DOMAIN_LEN && src[i] != '\0'; ++i) dst[i] = lowc(src[i]);
  dst[i] = '\0';
}

bool match_domain_pattern(const char* host, const char* pattern) {
  if (pattern[0] == '*' && pattern[1] == '.') {
    const char* suf = pattern + 1;  // ".corp.internal"
    const size_t hlen = std::strlen(host);
    const size_t slen = std::strlen(suf);
    if (hlen > slen && std::strcmp(host + (hlen - slen), suf) == 0) return true;
    return std::strcmp(host, pattern + 2) == 0;
  }
  return std::strcmp(host, pattern) == 0;
}

bool is_ipv4_blocked(uint32_t ip) {
  // Host-order IPv4 checks against RFC1918/loopback/link-local/CGNAT/multicast/reserved.
  if ((ip & 0xff000000u) == 0x00000000u) return true;  // 0.0.0.0/8
  if ((ip & 0xff000000u) == 0x0a000000u) return true;  // 10.0.0.0/8
  if ((ip & 0xffc00000u) == 0x64400000u) return true;  // 100.64.0.0/10
  if ((ip & 0xff000000u) == 0x7f000000u) return true;  // 127.0.0.0/8
  if ((ip & 0xffff0000u) == 0xa9fe0000u) return true;  // 169.254.0.0/16
  if ((ip & 0xfff00000u) == 0xac100000u) return true;  // 172.16.0.0/12
  if ((ip & 0xffff0000u) == 0xc0a80000u) return true;  // 192.168.0.0/16
  if ((ip & 0xffff0000u) == 0xc0000000u) return true;  // 192.0.0.0/16
  if ((ip & 0xf0000000u) == 0xe0000000u) return true;  // 224.0.0.0/4
  if ((ip & 0xf0000000u) == 0xf0000000u) return true;  // 240.0.0.0/4
  return false;
}

bool parse_numeric_ipv4_any_encoding(const char* host, uint32_t& out_ip) {
  // Detects canonical AND obfuscated IPv4 (octal, hex, single integer, shortened).
  const size_t n = std::strlen(host);
  if (n == 0) return false;
  uint32_t parts[4]{};
  int pcount = 0;
  size_t i = 0;
  while (i < n && pcount < 4) {
    const size_t start = i;
    int base = 10;
    if (host[i] == '0' && i + 1 < n && (host[i + 1] == 'x' || host[i + 1] == 'X')) {
      base = 16; i += 2;
    } else if (host[i] == '0' && i + 1 < n && std::isdigit(static_cast<unsigned char>(host[i + 1]))) {
      base = 8; i += 1;
    }
    if (i >= n) return false;
    uint64_t val = 0;
    size_t digits = 0;
    while (i < n && host[i] != '.') {
      const char c = host[i++];
      int d = -1;
      if (c >= '0' && c <= '9') d = c - '0';
      else if (base == 16 && c >= 'a' && c <= 'f') d = 10 + (c - 'a');
      else return false;
      if (d >= base) return false;
      val = val * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
      if (val > 0xffffffffULL) return false;
      ++digits;
    }
    if (digits == 0 || start == i) return false;
    parts[pcount++] = static_cast<uint32_t>(val);
    if (i < n && host[i] == '.') {
      ++i;
      if (i == n) return false;  // trailing dot
    }
  }
  if (i != n || pcount == 0) return false;
  if (pcount == 1) {
    out_ip = parts[0];
    return true;
  }
  if (pcount == 2) {
    if (parts[0] > 255u || parts[1] > 0xffffffu) return false;
    out_ip = (parts[0] << 24) | parts[1];
    return true;
  }
  if (pcount == 3) {
    if (parts[0] > 255u || parts[1] > 255u || parts[2] > 0xffffu) return false;
    out_ip = (parts[0] << 24) | (parts[1] << 16) | parts[2];
    return true;
  }
  if (parts[0] > 255u || parts[1] > 255u || parts[2] > 255u || parts[3] > 255u) return false;
  out_ip = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
  return true;
}

bool is_ipv6_blocked(const uint8_t b[16]) {
  bool all_zero = true;
  for (int i = 0; i < 16; ++i) if (b[i] != 0) all_zero = false;
  if (all_zero) return true;  // ::
  bool loopback = true;
  for (int i = 0; i < 15; ++i) if (b[i] != 0) loopback = false;
  if (loopback && b[15] == 1) return true;  // ::1
  if ((b[0] & 0xfeu) == 0xfcu) return true;  // fc00::/7 (includes fd00:ec2::254)
  if (b[0] == 0xfeu && (b[1] & 0xc0u) == 0x80u) return true;  // fe80::/10
  if (b[0] == 0xffu) return true;  // ff00::/8 multicast
  // IPv4-mapped ::ffff:0:0/96
  bool v4mapped = true;
  for (int i = 0; i < 10; ++i) if (b[i] != 0) v4mapped = false;
  if (v4mapped && b[10] == 0xffu && b[11] == 0xffu) {
    const uint32_t v4 = (static_cast<uint32_t>(b[12]) << 24) | (static_cast<uint32_t>(b[13]) << 16) |
                        (static_cast<uint32_t>(b[14]) << 8) | static_cast<uint32_t>(b[15]);
    return is_ipv4_blocked(v4);
  }
  // NAT64 64:ff9b::/96
  if (b[0] == 0x00u && b[1] == 0x64u && b[2] == 0xffu && b[3] == 0x9bu) {
    const uint32_t v4 = (static_cast<uint32_t>(b[12]) << 24) | (static_cast<uint32_t>(b[13]) << 16) |
                        (static_cast<uint32_t>(b[14]) << 8) | static_cast<uint32_t>(b[15]);
    return is_ipv4_blocked(v4);
  }
  // 2002::/16 6to4
  if (b[0] == 0x20u && b[1] == 0x02u) {
    const uint32_t v4 = (static_cast<uint32_t>(b[2]) << 24) | (static_cast<uint32_t>(b[3]) << 16) |
                        (static_cast<uint32_t>(b[4]) << 8) | static_cast<uint32_t>(b[5]);
    return is_ipv4_blocked(v4);
  }
  return false;
}

bool is_builtin_denied_host(const char* host) {
  if (std::strcmp(host, "localhost") == 0) return true;
  if (match_domain_pattern(host, "*.localhost")) return true;
  if (match_domain_pattern(host, "*.local")) return true;
  if (match_domain_pattern(host, "*.internal")) return true;
  if (std::strcmp(host, "metadata.google.internal") == 0) return true;
  if (std::strcmp(host, "metadata.goog") == 0) return true;
  return false;
}

}  // namespace

extern "C" {

BVM_API void bvm_ssrf_policy_init(bvm_ssrf_policy_t* pol, int require_https) {
  if (pol == nullptr) return;
  std::memset(pol, 0, sizeof(*pol));
  pol->require_https = require_https ? 1u : 0u;
}

BVM_API int32_t bvm_ssrf_add_deny_domain(bvm_ssrf_policy_t* pol, const char* pattern) {
  if (pol == nullptr || pattern == nullptr || pattern[0] == '\0') return BVM_ERR_INVALID_ARG;
  if (pol->deny_count >= BVM_SSRF_MAX_DOMAINS) return BVM_ERR_BUFFER_TOO_SMALL;
  copy_lower(pol->deny_domains[pol->deny_count++], pattern);
  return BVM_OK;
}

BVM_API int32_t bvm_ssrf_add_allow_domain(bvm_ssrf_policy_t* pol, const char* pattern) {
  if (pol == nullptr || pattern == nullptr || pattern[0] == '\0') return BVM_ERR_INVALID_ARG;
  if (pol->allow_count >= BVM_SSRF_MAX_DOMAINS) return BVM_ERR_BUFFER_TOO_SMALL;
  copy_lower(pol->allow_domains[pol->allow_count++], pattern);
  pol->allowlist_mode = 1u;
  return BVM_OK;
}

BVM_API int32_t bvm_ssrf_check(const bvm_ssrf_policy_t* pol, const char* url, size_t url_len) {
  if (url == nullptr || url_len == 0 || url_len > 2048u) return BVM_ERR_SSRF;
  for (size_t i = 0; i < url_len; ++i) {
    const unsigned char c = static_cast<unsigned char>(url[i]);
    if (c <= 0x20u || c == 0x7fu || c == '\\') return BVM_ERR_SSRF;
  }
  const char* sep = nullptr;
  for (size_t i = 0; i + 2 < url_len; ++i) {
    if (url[i] == ':' && url[i + 1] == '/' && url[i + 2] == '/') { sep = url + i; break; }
  }
  if (sep == nullptr) return BVM_ERR_SSRF;
  const size_t slen = static_cast<size_t>(sep - url);
  const bool is_https = ieq(url, slen, "https");
  const bool is_http = ieq(url, slen, "http");
  if (!is_https && !is_http) return BVM_ERR_SSRF;
  if (pol != nullptr && pol->require_https && !is_https) return BVM_ERR_SSRF;

  const size_t auth_start = slen + 3u;
  size_t auth_end = auth_start;
  while (auth_end < url_len && url[auth_end] != '/' && url[auth_end] != '?' && url[auth_end] != '#') {
    if (url[auth_end] == '@') return BVM_ERR_SSRF;  // userinfo authority spoofing
    ++auth_end;
  }
  if (auth_end <= auth_start) return BVM_ERR_SSRF;

  char host[256]{};
  size_t hlen = 0;
  bool is_v6 = false;
  if (url[auth_start] == '[') {
    is_v6 = true;
    size_t close = auth_start + 1u;
    while (close < auth_end && url[close] != ']') {
      if (url[close] == '%') return BVM_ERR_SSRF;  // zone ID forbidden
      ++close;
    }
    if (close >= auth_end || close == auth_start + 1u) return BVM_ERR_SSRF;
    hlen = close - (auth_start + 1u);
    if (hlen >= sizeof(host)) return BVM_ERR_SSRF;
    for (size_t i = 0; i < hlen; ++i) host[i] = lowc(url[auth_start + 1u + i]);
  } else {
    size_t end = auth_start;
    while (end < auth_end && url[end] != ':') ++end;
    hlen = end - auth_start;
    if (hlen == 0 || hlen >= sizeof(host)) return BVM_ERR_SSRF;
    for (size_t i = 0; i < hlen; ++i) host[i] = lowc(url[auth_start + i]);
    if (hlen > 1 && host[hlen - 1] == '.') host[--hlen] = '\0';  // strip trailing FQDN dot
  }
  host[hlen] = '\0';

  if (is_v6) {
    uint8_t b[16]{};
    if (::inet_pton(AF_INET6, host, b) != 1) return BVM_ERR_SSRF;
    if (is_ipv6_blocked(b)) return BVM_ERR_SSRF;
    if (pol != nullptr && pol->allowlist_mode) return BVM_ERR_SSRF;
    return BVM_OK;
  }
  // Reject percent-encoded hostnames.
  if (std::strchr(host, '%') != nullptr) return BVM_ERR_SSRF;

  uint32_t ip = 0;
  if (parse_numeric_ipv4_any_encoding(host, ip)) {
    // Reject non-canonical obfuscated IPv4 encodings unconditionally.
    struct in_addr addr{};
    if (::inet_pton(AF_INET, host, &addr) != 1) return BVM_ERR_SSRF;
    if (is_ipv4_blocked(ip)) return BVM_ERR_SSRF;
    if (pol != nullptr && pol->allowlist_mode) return BVM_ERR_SSRF;
    return BVM_OK;
  }
  if (is_builtin_denied_host(host)) return BVM_ERR_SSRF;
  if (pol != nullptr) {
    for (uint8_t i = 0; i < pol->deny_count; ++i) {
      if (match_domain_pattern(host, pol->deny_domains[i])) return BVM_ERR_SSRF;
    }
    if (pol->allowlist_mode) {
      bool allowed = false;
      for (uint8_t i = 0; i < pol->allow_count; ++i) {
        if (match_domain_pattern(host, pol->allow_domains[i])) { allowed = true; break; }
      }
      if (!allowed) return BVM_ERR_SSRF;
    }
  }
  return BVM_OK;
}

}  // extern "C"
