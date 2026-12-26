#include "net/http_codec.hpp"
#include "net/proxy_internal.hpp"
#include "bvm_grpc.h"
#include "bvm_model_guard.h"
#include "bvm_multimodal.h"
#include "bvm_x509.h"

#include <cstdio>
#include <cstring>

namespace bvm_proxy_int {

void send_signed_resp_fast(const bvm_net_proxy_t* p, int fd, int code, const char* reason,
                           std::string_view body, const char* verdict, bool keep_alive) {
  uint8_t digest[32]{}, sig[64]{};
  const size_t vlen = std::strlen(verdict);
  if (vlen + 1u + body.size() <= 512u) {
    uint8_t msg[512];
    std::memcpy(msg, verdict, vlen);
    msg[vlen] = ':';
    if (!body.empty()) std::memcpy(msg + vlen + 1u, body.data(), body.size());
    bvm_sha256(msg, vlen + 1u + body.size(), digest);
  } else {
    std::string m;
    m.reserve(vlen + 1u + body.size());
    m.append(verdict, vlen); m.push_back(':'); m.append(body);
    bvm_sha256(reinterpret_cast<const uint8_t*>(m.data()), m.size(), digest);
  }
  bvm_ed25519_sign(digest, 32, p->signer_sk, sig);
  char sig_hex[129];
  bvm_http::hex_encode_buf(sig, 64, sig_hex);
  if (body.size() <= 256u) {
    char out[768];
    const int n = std::snprintf(
        out, sizeof(out),
        "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
        "Connection: %s\r\nX-Bastion-Verdict: %s\r\nX-Bastion-Receipt: %s\r\n\r\n%.*s",
        code, reason, body.size(), keep_alive ? "keep-alive" : "close",
        verdict, sig_hex, static_cast<int>(body.size()), body.data());
    if (n > 0 && static_cast<size_t>(n) < sizeof(out)) {
      bvm_http::send_all(fd, out, static_cast<size_t>(n));
      return;
    }
  }
  bvm_http::send_resp(fd, code, reason, std::string(body), verdict, sig_hex, "application/json", keep_alive);
}

bool check_proxy_auth_sv(const bvm_net_proxy_t* p, std::string_view head) {
  if (!p->auth_enabled) return true;
  return check_proxy_auth(p, std::string(head));
}

bool handle_gold_route(bvm_net_proxy_t* p, int fd, std::string_view method,
                       std::string_view path, std::string_view body,
                       std::string_view req_head, bool keep_alive) {
  (void)req_head;
  if (method != "POST") return false;
  if (path == "/v1/grpc/extproc") {
    bvm_extproc_decision_t dec{};
    uint8_t rf[4600]{};
    size_t rl = 0u;
    const uint8_t* bp = reinterpret_cast<const uint8_t*>(body.data());
    const int32_t rc = bvm_grpc_inspect_extproc(p->master_key, "default", bp, body.size(),
                                                &dec, rf, sizeof(rf), &rl);
    if (rc != BVM_OK || dec.action == BVM_EXTPROC_IMMEDIATE_403) {
      p->blocked_total.fetch_add(1, std::memory_order_relaxed);
      char jb[256]{};
      std::snprintf(jb, sizeof(jb), "{\"action\":\"IMMEDIATE_403\",\"grpc_status\":%u,\"reason\":\"%s\"}",
                    dec.grpc_status, dec.reason);
      send_signed_resp_fast(p, fd, 403, "Forbidden", jb, "DENY", keep_alive);
    } else if (dec.action == BVM_EXTPROC_MUTATE) {
      char jb[256]{};
      std::snprintf(jb, sizeof(jb), "{\"action\":\"MUTATE\",\"grpc_status\":0,\"mutated_len\":%zu}",
                    dec.mutated_len);
      send_signed_resp_fast(p, fd, 200, "OK", jb, "ALLOW", keep_alive);
    } else {
      send_signed_resp_fast(p, fd, 200, "OK", "{\"action\":\"CONTINUE\",\"grpc_status\":0}", "ALLOW", keep_alive);
    }
    return true;
  }
  if (path == "/v1/scan/media") {
    bvm_media_scan_result_t mr{};
    bvm_multimodal_scan(reinterpret_cast<const uint8_t*>(body.data()), body.size(), &mr);
    if (mr.blocked) {
      p->blocked_total.fetch_add(1, std::memory_order_relaxed);
      char jb[256]{};
      std::snprintf(jb, sizeof(jb), "{\"blocked\":true,\"kind\":%u,\"reason\":\"%s\"}", mr.kind, mr.reason);
      send_signed_resp_fast(p, fd, 403, "Forbidden", jb, "DENY", keep_alive);
    } else {
      send_signed_resp_fast(p, fd, 200, "OK", "{\"blocked\":false,\"verdict\":\"ALLOW\"}", "ALLOW", keep_alive);
    }
    return true;
  }
  if (path == "/v1/scan/model") {
    bvm_model_scan_result_t sr{};
    const uint8_t* bp = reinterpret_cast<const uint8_t*>(body.data());
    if (body.size() >= 4u && std::memcmp(bp, "GGUF", 4) == 0) bvm_model_scan_gguf(bp, body.size(), &sr);
    else if (body.size() >= 8u && bp[0] != 0x80u && bp[0] != 'c') bvm_model_scan_safetensors(bp, body.size(), &sr);
    else bvm_model_scan_pickle(bp, body.size(), &sr);
    if (sr.blocked) {
      p->blocked_total.fetch_add(1, std::memory_order_relaxed);
      char jb[256]{};
      std::snprintf(jb, sizeof(jb), "{\"blocked\":true,\"format\":%u,\"reason\":\"%s\"}", sr.format, sr.reason);
      send_signed_resp_fast(p, fd, 403, "Forbidden", jb, "DENY", keep_alive);
    } else {
      send_signed_resp_fast(p, fd, 200, "OK", "{\"blocked\":false,\"verdict\":\"ALLOW\"}", "ALLOW", keep_alive);
    }
    return true;
  }
  return false;
}

}  // namespace bvm_proxy_int
