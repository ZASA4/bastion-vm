#include "net/http_codec.hpp"
#include "net/proxy_internal.hpp"
#include "bvm_ast_guard.h"
#include "bvm_auth.h"
#include "bvm_ws_h2.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

std::string json_get_str(const std::string& j, const char* key) {
  const std::string needle = std::string("\"") + key + "\"";
  size_t pos = j.find(needle);
  if (pos == std::string::npos) return {};
  pos = j.find(':', pos + needle.size());
  if (pos == std::string::npos) return {};
  pos = j.find('"', pos + 1);
  if (pos == std::string::npos) return {};
  std::string out;
  for (size_t i = pos + 1; i < j.size(); ++i) {
    if (j[i] == '\\' && i + 1 < j.size()) { out.push_back(j[++i]); continue; }
    if (j[i] == '"') break;
    out.push_back(j[i]);
  }
  return out;
}

std::string get_header_val(const std::string& head, const char* name_lower) {
  const std::string hl = bvm_http::to_lower(head);
  const std::string needle = std::string("\r\n") + name_lower + ":";
  size_t pos = hl.find(needle);
  if (pos == std::string::npos) return {};
  pos += needle.size();
  while (pos < head.size() && (head[pos] == ' ' || head[pos] == '\t')) ++pos;
  size_t end = head.find("\r\n", pos);
  if (end == std::string::npos) end = head.size();
  return head.substr(pos, end - pos);
}

std::string sign_ed_hex(const bvm_net_proxy_t* p, const std::string& verdict, const std::string& body) {
  uint8_t digest[32]{}, sig[64]{};
  std::string msg = verdict + ":" + body;
  bvm_sha256(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), digest);
  bvm_ed25519_sign(digest, 32, p->signer_sk, sig);
  return bvm_http::hex_encode(sig, 64);
}

void send_ws_text(int fd, const char* data, size_t len) {
  std::string frame;
  frame.reserve(len + 10u);
  frame.push_back(static_cast<char>(0x81u));
  if (len <= 125u) {
    frame.push_back(static_cast<char>(len));
  } else if (len <= 65535u) {
    frame.push_back(static_cast<char>(126u));
    frame.push_back(static_cast<char>((len >> 8) & 0xffu));
    frame.push_back(static_cast<char>(len & 0xffu));
  } else return;
  if (len > 0) frame.append(data, len);
  bvm_http::send_all(fd, frame.data(), frame.size());
}

}  // namespace

namespace bvm_proxy_int {

bool check_proxy_auth(const bvm_net_proxy_t* p, const std::string& head) {
  if (!p->auth_enabled) return true;
  const std::string auth = get_header_val(head, "authorization");
  if (auth.size() <= 7 || bvm_http::to_lower(auth.substr(0, 7)) != "bearer ") return false;
  const std::string tok = auth.substr(7);
  bvm_auth_policy_t pol{};
  pol.pinned_alg = p->auth_alg;
  pol.verify_key = p->auth_key.data();
  pol.verify_key_len = p->auth_key.size();
  pol.expected_iss = p->auth_iss.empty() ? nullptr : p->auth_iss.c_str();
  pol.expected_aud = p->auth_aud.empty() ? nullptr : p->auth_aud.c_str();
  pol.now_unix_s = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
      std::chrono::system_clock::now().time_since_epoch()).count());
  pol.clock_skew_s = 60;
  bvm_auth_claims_t claims{};
  return bvm_jwt_verify(tok.data(), tok.size(), &pol, &claims) == BVM_OK;
}

bool check_ast_body(const std::string& body, const char*& out_err) {
  const std::string sql = json_get_str(body, "sql");
  if (!sql.empty()) {
    bvm_ast_result_t ar{};
    if (bvm_sql_ast_check(sql.data(), sql.size(), &ar) == BVM_OK && ar.blocked) {
      out_err = "{\"error\":\"sql_ast_blocked\"}";
      return false;
    }
  }
  std::string cmd = json_get_str(body, "cmd");
  if (cmd.empty()) cmd = json_get_str(body, "command");
  if (!cmd.empty()) {
    bvm_ast_result_t ar{};
    if (bvm_shell_ast_check(cmd.data(), cmd.size(), "/ws", &ar) == BVM_OK && ar.blocked) {
      out_err = "{\"error\":\"shell_ast_blocked\"}";
      return false;
    }
  }
  return true;
}

void send_signed_resp(const bvm_net_proxy_t* p, int fd, int code, const char* reason,
                      const std::string& body, const std::string& verdict,
                      const std::string& req_head, bool keep_alive) {
  const std::string sig = sign_ed_hex(p, verdict, body);
  const bool want_hybrid = !get_header_val(req_head, "x-bastion-request-hybrid-sig").empty();
  if (!want_hybrid) {
    bvm_http::send_resp(fd, code, reason, body, verdict, sig, "application/json", keep_alive);
    return;
  }
  uint8_t digest[32]{}, hsig[BVM_HYBRID_SIG_BYTES]{};
  const std::string msg = verdict + ":" + body;
  bvm_sha256(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), digest);
  bvm_hybrid_sig_sign(digest, 32, p->hybrid_sk, hsig);
  const std::string hhex = bvm_http::hex_encode(hsig, BVM_HYBRID_SIG_BYTES);
  char hdr[256]{};
  std::snprintf(hdr, sizeof(hdr),
                "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
                "Connection: %s\r\nX-Bastion-Verdict: %s\r\n",
                code, reason, body.size(), keep_alive ? "keep-alive" : "close", verdict.c_str());
  std::string out(hdr);
  out += "X-Bastion-Receipt: " + sig + "\r\n";
  out += "X-Bastion-Hybrid-Sig: " + hhex + "\r\n\r\n";
  out += body;
  bvm_http::send_all(fd, out.data(), out.size());
}

void handle_mcp_request(bvm_net_proxy_t* p, int fd, const std::string& body,
                        const std::string& head, bool keep_alive) {
  const std::string tool = json_get_str(body, "tool_name");
  const std::string desc = json_get_str(body, "description");
  const std::string schema = json_get_str(body, "inputSchema");
  if (!tool.empty()) {
    bvm_mcp_tool_def_t def{tool.c_str(), desc.c_str(), schema.c_str()};
    int32_t rc = BVM_ERR_INTERNAL;
    {
      std::lock_guard<std::mutex> lk(p->state_mu);
      rc = bvm_mcp_pin_verify_call(p->mcp_guard, &def);
    }
    if (rc != BVM_OK) {
      p->blocked_total.fetch_add(1, std::memory_order_relaxed);
      send_signed_resp(p, fd, 403, "Forbidden", "{\"error\":\"mcp_rugpull_blocked\"}", "DENY", head, keep_alive);
      return;
    }
  }
  const char* ast_err = nullptr;
  if (!check_ast_body(body, ast_err)) {
    p->blocked_total.fetch_add(1, std::memory_order_relaxed);
    send_signed_resp(p, fd, 403, "Forbidden", ast_err, "DENY", head, keep_alive);
    return;
  }
  send_signed_resp(p, fd, 200, "OK", "{\"verdict\":\"ALLOW\",\"mcp_verified\":true}", "ALLOW", head, keep_alive);
}

void handle_ws_realtime(bvm_net_proxy_t* p, int fd, const std::string& head) {
  const std::string key = get_header_val(head, "sec-websocket-key");
  char accept[64]{}; size_t alen = 0;
  if (key.empty() || bvm_ws_accept_key(key.data(), key.size(), accept, sizeof(accept), &alen) != BVM_OK) {
    send_simple_http(fd, 400, "Bad Request", "{\"error\":\"bad_ws_key\"}", "application/json");
    return;
  }
  char upg[256]{};
  std::snprintf(upg, sizeof(upg),
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                "Connection: Upgrade\r\nSec-WebSocket-Accept: %.*s\r\n\r\n",
                static_cast<int>(alen), accept);
  if (!bvm_http::send_all(fd, upg, std::strlen(upg))) return;
  bvm_ws_guard_t* wg = bvm_ws_guard_create(p->master_key, "ws-default");
  std::vector<uint8_t> rx;
  uint8_t tmp[4096];
  char out_buf[8192];
  for (int iter = 0; iter < 128; ++iter) {
    const ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) break;
    rx.insert(rx.end(), tmp, tmp + r);
    while (rx.size() >= 2) {
      size_t olen = 0; uint16_t close_code = 0;
      bvm_ws_frame_t hdr{};
      uint8_t dummy[8192]{};
      const int32_t dec = bvm_ws_decode_frame(rx.data(), rx.size(), &hdr, dummy, sizeof(dummy));
      if (dec == BVM_ERR_BUFFER_TOO_SMALL) break;
      if (dec != BVM_OK || hdr.opcode == BVM_WS_OP_CLOSE) { bvm_ws_guard_destroy(wg); return; }
      const int32_t rc = bvm_ws_guard_ingest_client(
          wg, rx.data(), hdr.consumed, out_buf, sizeof(out_buf), &olen, &close_code);
      rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(hdr.consumed));
      if (rc != BVM_OK) {
        p->blocked_total.fetch_add(1, std::memory_order_relaxed);
        uint8_t cf[64]{}; size_t cl = 0;
        bvm_ws_build_close(close_code ? close_code : BVM_WS_CLOSE_POLICY, "policy_violation", cf, sizeof(cf), &cl);
        if (cl > 0) bvm_http::send_all(fd, reinterpret_cast<const char*>(cf), cl);
        bvm_ws_guard_destroy(wg);
        return;
      }
      if (olen > 0) send_ws_text(fd, out_buf, olen);
    }
  }
  bvm_ws_guard_destroy(wg);
}

void handle_tls13_client(bvm_net_proxy_t* p, int fd) {
  bvm_http::set_sock_timeout(fd, p->timeout_ms);
  bvm_tls13_conn_t* conn = bvm_tls13_create(&p->tls_cfg);
  if (conn != nullptr && bvm_tls13_handshake_server(conn, fd) == BVM_OK) {
    uint8_t rbuf[4096]{}; size_t rlen = 0;
    if (bvm_tls13_read(conn, fd, rbuf, sizeof(rbuf) - 1, &rlen) == BVM_OK && rlen > 0) {
      const std::string req(reinterpret_cast<const char*>(rbuf), rlen);
      const bool ok_auth = req.find("GET /health ") == 0 || check_proxy_auth(p, req);
      const std::string resp = ok_auth
          ? "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 39\r\n\r\n"
            "{\"status\":\"ok\",\"tls13\":true,\"v\":\"1.0.0\"}"
          : "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n"
            "{\"error\":\"unauthorized\"}";
      bvm_tls13_write(conn, fd, reinterpret_cast<const uint8_t*>(resp.data()), resp.size());
    }
  }
  bvm_tls13_destroy(conn);
  ::close(fd);
}

}  // namespace bvm_proxy_int

extern "C" {

BVM_API int32_t bvm_net_proxy_enable_tls13(bvm_net_proxy_t* p, uint16_t cipher_suite,
                                           int require_mtls, const uint8_t* expected_peer_pk,
                                           int pin_peer_pk) {
  if (p == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(&p->tls_cfg, 0, sizeof(p->tls_cfg));
  p->tls_cfg.cipher_suite = cipher_suite ? cipher_suite : BVM_TLS13_SUITE_AES256_GCM_SHA256;
  p->tls_cfg.require_mtls = require_mtls;
  std::memcpy(p->tls_cfg.local_ed_sk, p->signer_sk, 64);
  std::memcpy(p->tls_cfg.local_ed_pk, p->signer_pk, 32);
  if (expected_peer_pk != nullptr && pin_peer_pk) {
    std::memcpy(p->tls_cfg.expected_peer_pk, expected_peer_pk, 32);
    p->tls_cfg.pin_peer_pk = 1;
  }
  p->tls13_enabled = true;
  return BVM_OK;
}

BVM_API int32_t bvm_net_proxy_set_auth(bvm_net_proxy_t* p, uint32_t pinned_alg,
                                       const uint8_t* verify_key, size_t verify_key_len,
                                       const char* expected_iss, const char* expected_aud) {
  if (p == nullptr || verify_key == nullptr || verify_key_len == 0) return BVM_ERR_INVALID_ARG;
  if (pinned_alg != BVM_AUTH_ALG_HS256 && pinned_alg != BVM_AUTH_ALG_EDDSA) return BVM_ERR_INVALID_ARG;
  p->auth_alg = pinned_alg;
  p->auth_key.assign(verify_key, verify_key + verify_key_len);
  p->auth_iss = expected_iss ? expected_iss : "";
  p->auth_aud = expected_aud ? expected_aud : "";
  p->auth_enabled = true;
  return BVM_OK;
}

BVM_API int32_t bvm_net_proxy_pin_mcp(bvm_net_proxy_t* p, const char* tool_name,
                                      const char* description, const char* input_schema_json,
                                      const uint8_t manifest_sig[64]) {
  if (p == nullptr || p->mcp_guard == nullptr || tool_name == nullptr || manifest_sig == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  bvm_mcp_tool_def_t def{tool_name, description ? description : "",
                         input_schema_json ? input_schema_json : "{}"};
  std::lock_guard<std::mutex> lk(p->state_mu);
  return bvm_mcp_pin_register(p->mcp_guard, &def, manifest_sig);
}

BVM_API int32_t bvm_net_proxy_get_hybrid_pk(const bvm_net_proxy_t* p, uint8_t* out_pk, size_t cap) {
  if (p == nullptr || out_pk == nullptr || cap < BVM_HYBRID_SIG_PK_BYTES) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memcpy(out_pk, p->hybrid_pk, BVM_HYBRID_SIG_PK_BYTES);
  return BVM_OK;
}

}  // extern "C"
