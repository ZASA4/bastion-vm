#ifndef BVM_HTTP_CODEC_HPP
#define BVM_HTTP_CODEC_HPP

#include <arpa/inet.h>
#include <cctype>
#include <cstdlib>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace bvm_http {

inline std::string hex_encode(const uint8_t* data, size_t len) {
  static const char H[] = "0123456789abcdef";
  std::string out(len * 2, '0');
  for (size_t i = 0; i < len; ++i) {
    out[i * 2] = H[(data[i] >> 4) & 0xf];
    out[i * 2 + 1] = H[data[i] & 0xf];
  }
  return out;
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

inline bool send_all(int fd, const char* data, size_t len) {
  size_t off = 0;
  while (off < len) {
    const ssize_t w = ::send(fd, data + off, len - off, 0);
    if (w <= 0) return false;
    off += static_cast<size_t>(w);
  }
  return true;
}

inline bool read_http_msg(int fd, std::string& head, std::string& body, uint32_t timeout_ms) {
  set_sock_timeout(fd, timeout_ms);
  std::string raw;
  char tmp[2048];
  size_t hdr_end = std::string::npos;
  size_t clen = 0;
  while (raw.size() < 262144u) {
    const ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) break;
    raw.append(tmp, static_cast<size_t>(r));
    if (hdr_end == std::string::npos) {
      hdr_end = raw.find("\r\n\r\n");
      if (hdr_end != std::string::npos) {
        head = raw.substr(0, hdr_end);
        std::string lower = head;
        for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        const size_t cp = lower.find("content-length:");
        if (cp != std::string::npos) {
          size_t v = cp + 15u;
          while (v < lower.size() && lower[v] == ' ') ++v;
          clen = static_cast<size_t>(std::strtoul(lower.c_str() + v, nullptr, 10));
        }
      }
    }
    if (hdr_end != std::string::npos && raw.size() >= hdr_end + 4u + clen) {
      body = raw.substr(hdr_end + 4u, clen);
      return true;
    }
  }
  return hdr_end != std::string::npos;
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
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) { ::close(fd); return false; }
  if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) { ::close(fd); return false; }
  std::ostringstream oss;
  oss << "POST " << path << " HTTP/1.1\r\nHost: " << host << "\r\nContent-Type: application/json\r\n"
      << "Content-Length: " << req_body.size() << "\r\nConnection: close\r\n\r\n" << req_body;
  const std::string req = oss.str();
  std::string head;
  const bool ok = send_all(fd, req.data(), req.size()) && read_http_msg(fd, head, out_body, timeout_ms);
  ::close(fd);
  if (!ok) return false;
  out_status = parse_status(head);
  return out_status > 0;
}

inline void send_resp(int fd, int code, const char* reason, const std::string& body,
                      const std::string& verdict, const std::string& receipt,
                      const char* ctype = "application/json") {
  std::ostringstream oss;
  oss << "HTTP/1.1 " << code << " " << reason << "\r\nContent-Type: " << ctype
      << "\r\nContent-Length: " << body.size() << "\r\nConnection: close\r\n";
  if (!verdict.empty()) oss << "X-Bastion-Verdict: " << verdict << "\r\n";
  if (!receipt.empty()) oss << "X-Bastion-Receipt: " << receipt << "\r\n";
  oss << "\r\n" << body;
  const std::string s = oss.str();
  send_all(fd, s.data(), s.size());
}

}  // namespace bvm_http

#endif  // BVM_HTTP_CODEC_HPP
