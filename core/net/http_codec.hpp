#ifndef BVM_HTTP_CODEC_HPP
#define BVM_HTTP_CODEC_HPP

#include <arpa/inet.h>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace bvm_http {

inline void hex_encode_buf(const uint8_t* data, size_t len, char* out) {
  static const char H[] = "0123456789abcdef";
  for (size_t i = 0; i < len; ++i) {
    out[i * 2] = H[(data[i] >> 4) & 0xf];
    out[i * 2 + 1] = H[data[i] & 0xf];
  }
  out[len * 2] = '\0';
}

inline std::string hex_encode(const uint8_t* data, size_t len) {
  static const char H[] = "0123456789abcdef";
  std::string out(len * 2, '0');
  for (size_t i = 0; i < len; ++i) {
    out[i * 2] = H[(data[i] >> 4) & 0xf];
    out[i * 2 + 1] = H[data[i] & 0xf];
  }
  return out;
}

inline size_t find_ci(std::string_view hay, std::string_view needle) {
  if (needle.empty() || hay.size() < needle.size()) return std::string_view::npos;
  const char n0 = static_cast<char>(std::tolower(static_cast<unsigned char>(needle[0])));
  for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
    if (static_cast<char>(std::tolower(static_cast<unsigned char>(hay[i]))) != n0) continue;
    bool ok = true;
    for (size_t j = 1; j < needle.size(); ++j) {
      if (static_cast<char>(std::tolower(static_cast<unsigned char>(hay[i + j]))) !=
          static_cast<char>(std::tolower(static_cast<unsigned char>(needle[j])))) { ok = false; break; }
    }
    if (ok) return i;
  }
  return std::string_view::npos;
}

inline void set_sock_timeout(int fd, uint32_t ms) {
  struct timeval tv{};
  tv.tv_sec = static_cast<time_t>(ms / 1000u);
  tv.tv_usec = static_cast<suseconds_t>((ms % 1000u) * 1000u);
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

inline void set_tcp_nodelay(int fd) {
  int one = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

inline bool send_all(int fd, const char* data, size_t len) {
#ifdef MSG_NOSIGNAL
  const int flags = MSG_NOSIGNAL;
#else
  const int flags = 0;
#endif
  size_t off = 0;
  while (off < len) {
    const ssize_t w = ::send(fd, data + off, len - off, flags);
    if (w <= 0) return false;
    off += static_cast<size_t>(w);
  }
  return true;
}

inline std::string to_lower(const std::string& s) {
  std::string out = s;
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

inline size_t parse_content_length_sv(std::string_view head) {
  const size_t cp = find_ci(head, "content-length:");
  if (cp == std::string_view::npos) return 0;
  size_t v = cp + 15u;
  while (v < head.size() && head[v] == ' ') ++v;
  size_t res = 0;
  while (v < head.size() && head[v] >= '0' && head[v] <= '9') {
    res = res * 10u + static_cast<size_t>(head[v++] - '0');
  }
  return res;
}

inline bool want_keep_alive_sv(std::string_view head) {
  if (find_ci(head, "connection: close") != std::string_view::npos) return false;
  if (find_ci(head, "connection: keep-alive") != std::string_view::npos) return true;
  const size_t eol = head.find("\r\n");
  const std::string_view first = eol == std::string_view::npos ? head : head.substr(0, eol);
  return first.find("HTTP/1.1") != std::string_view::npos;
}

inline size_t parse_content_length(const std::string& head_lower) {
  return parse_content_length_sv(head_lower);
}

inline bool want_keep_alive(const std::string& head) {
  return want_keep_alive_sv(head);
}

inline bool read_http_msg_sv(int fd, std::string& rx_buf, size_t& consumed,
                             std::string_view& head, std::string_view& body, uint32_t timeout_ms) {
  if (consumed > 0u) {
    if (consumed >= rx_buf.size()) rx_buf.clear();
    else rx_buf.erase(0, consumed);
    consumed = 0u;
  }
  char tmp[4096];
  size_t hdr_end = rx_buf.find("\r\n\r\n");
  while (hdr_end == std::string::npos && rx_buf.size() < 262144u) {
    (void)timeout_ms;
    const ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) return false;
    rx_buf.append(tmp, static_cast<size_t>(r));
    hdr_end = rx_buf.find("\r\n\r\n");
  }
  if (hdr_end == std::string::npos) return false;
  const std::string_view h(rx_buf.data(), hdr_end);
  const size_t clen = parse_content_length_sv(h);
  const size_t need = hdr_end + 4u + clen;
  if (need > 1048576u) return false;
  while (rx_buf.size() < need) {
    const ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) return false;
    rx_buf.append(tmp, static_cast<size_t>(r));
  }
  head = std::string_view(rx_buf.data(), hdr_end);
  body = std::string_view(rx_buf.data() + hdr_end + 4u, clen);
  consumed = need;
  return true;
}

inline bool read_http_msg_buf(int fd, std::string& rx_buf,
                              std::string& head, std::string& body, uint32_t timeout_ms) {
  size_t consumed = 0u;
  std::string_view hv, bv;
  if (!read_http_msg_sv(fd, rx_buf, consumed, hv, bv, timeout_ms)) return false;
  head.assign(hv);
  body.assign(bv);
  if (consumed >= rx_buf.size()) rx_buf.clear();
  else rx_buf.erase(0, consumed);
  return true;
}

inline bool read_http_msg(int fd, std::string& head, std::string& body, uint32_t timeout_ms) {
  std::string rx_buf;
  return read_http_msg_buf(fd, rx_buf, head, body, timeout_ms);
}

inline int parse_status(const std::string& head) {
  const size_t sp = head.find(' ');
  return sp == std::string::npos ? 0 : std::atoi(head.c_str() + sp + 1);
}

inline bool forward_upstream(const std::string& host, uint16_t port, const std::string& path,
                             const std::string& req_body, uint32_t timeout_ms,
                             int& out_status, std::string& out_body) {
  if (host.empty() || port == 0) return false;
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return false;
  set_sock_timeout(fd, timeout_ms);
  set_tcp_nodelay(fd);
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) { ::close(fd); return false; }
  if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) { ::close(fd); return false; }
  std::string req;
  req.reserve(req_body.size() + 160u);
  req += "POST "; req += path; req += " HTTP/1.1\r\nHost: "; req += host;
  req += "\r\nContent-Type: application/json\r\nContent-Length: ";
  req += std::to_string(req_body.size());
  req += "\r\nConnection: close\r\n\r\n";
  req += req_body;
  std::string head;
  const bool ok = send_all(fd, req.data(), req.size()) && read_http_msg(fd, head, out_body, timeout_ms);
  ::close(fd);
  if (!ok) return false;
  out_status = parse_status(head);
  return out_status > 0;
}

inline bool send_chunk(int fd, const char* data, size_t len) {
  if (len == 0) return true;
  char hdr[32]{};
  const int hn = std::snprintf(hdr, sizeof(hdr), "%zx\r\n", len);
  return hn > 0 && send_all(fd, hdr, static_cast<size_t>(hn)) &&
         send_all(fd, data, len) && send_all(fd, "\r\n", 2);
}

inline void send_resp(int fd, int code, const char* reason, const std::string& body,
                      const std::string& verdict, const std::string& receipt,
                      const char* ctype = "application/json", bool keep_alive = false) {
  char cl_buf[32]{};
  std::snprintf(cl_buf, sizeof(cl_buf), "%zu", body.size());
  char code_buf[16]{};
  std::snprintf(code_buf, sizeof(code_buf), "%d", code);
  std::string s;
  s.reserve(body.size() + verdict.size() + receipt.size() + 192u);
  s += "HTTP/1.1 "; s += code_buf; s += ' '; s += reason;
  s += "\r\nContent-Type: "; s += ctype;
  s += "\r\nContent-Length: "; s += cl_buf;
  s += keep_alive ? "\r\nConnection: keep-alive\r\n" : "\r\nConnection: close\r\n";
  if (!verdict.empty()) { s += "X-Bastion-Verdict: "; s += verdict; s += "\r\n"; }
  if (!receipt.empty()) { s += "X-Bastion-Receipt: "; s += receipt; s += "\r\n"; }
  s += "\r\n";
  s += body;
  send_all(fd, s.data(), s.size());
}

}  // namespace bvm_http

#endif  // BVM_HTTP_CODEC_HPP
