#include "net/http_codec.hpp"
#include "net/proxy_internal.hpp"
#include "bvm_injection.h"
#include "bvm_stream_vault.h"
#include "bvm_wire.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace {

std::string sign_receipt_hex(const bvm_net_proxy_t* p, const std::string& verdict, const std::string& body) {
  uint8_t digest[32]{}, sig[64]{};
  const std::string msg = verdict + ":" + body;
  bvm_sha256(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), digest);
  bvm_ed25519_sign(digest, 32, p->signer_sk, sig);
  return bvm_http::hex_encode(sig, 64);
}

bool contains_ssrf_url(const bvm_ssrf_policy_t* pol, const std::string& text) {
  static const char* const SCHEMES[] = {"http://", "https://", "file://", "gopher://", "dict://"};
  for (const char* sch : SCHEMES) {
    size_t pos = 0;
    while ((pos = text.find(sch, pos)) != std::string::npos) {
      size_t end = pos;
      while (end < text.size() && text[end] != ' ' && text[end] != '"' &&
             text[end] != '\'' && text[end] != '\n' && text[end] != '\r' &&
             text[end] != '}' && text[end] != ')') {
        ++end;
      }
      if (bvm_ssrf_check(pol, text.data() + pos, end - pos) == BVM_ERR_SSRF) return true;
      pos = end;
    }
  }
  return false;
}

uint64_t elapsed_ns(std::chrono::steady_clock::time_point t0) {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count());
}

}  // namespace

namespace bvm_proxy_int {

void send_simple_http(int fd, int code, const char* reason, const char* body, const char* ctype) {
  bvm_http::send_resp(fd, code, reason, body ? body : "", "", "", ctype);
}

void record_latency_ns(bvm_net_proxy_t* p, uint64_t ns) {
  const uint64_t idx = p->lat_idx.fetch_add(1, std::memory_order_relaxed) % bvm_net_proxy::kLatRing;
  p->lat_ns[idx].store(ns, std::memory_order_relaxed);
}

void handle_client_fd(bvm_net_proxy_t* p, int fd) {
  const auto t0 = std::chrono::steady_clock::now();
  p->req_total.fetch_add(1, std::memory_order_relaxed);
  std::string head, body;
  if (!bvm_http::read_http_msg(fd, head, body, p->timeout_ms)) { ::close(fd); return; }

  const size_t sp1 = head.find(' ');
  const size_t sp2 = sp1 == std::string::npos ? std::string::npos : head.find(' ', sp1 + 1);
  if (sp1 == std::string::npos || sp2 == std::string::npos) {
    send_simple_http(fd, 400, "Bad Request", "{\"error\":\"bad_http\"}", "application/json");
    ::close(fd); return;
  }
  const std::string method = head.substr(0, sp1);
  const std::string path = head.substr(sp1 + 1, sp2 - sp1 - 1);

  if (method == "GET" && path == "/health") {
    bvm_http::send_resp(fd, 200, "OK", "{\"status\":\"ok\",\"version\":\"1.0.0\"}", "ALLOW", "");
    record_latency_ns(p, elapsed_ns(t0));
    ::close(fd); return;
  }
  if (method == "POST" && (path == "/v1/verify" || path == "/v1/chat/completions" || path == "/v1/messages")) {
    bvm_wire_parsed_t wp{};
    bvm_wire_parse(body.data(), body.size(), &wp);
    const std::string scan_text = wp.prompt_len > 0 ? std::string(wp.prompt, wp.prompt_len) : body;
    const std::string tenant = wp.tenant_id[0] != '\0' ? wp.tenant_id : "default";

    bvm_inj_result_t ir{};
    bvm_injection_scan(scan_text.data(), scan_text.size(), &ir);
    const bool inj_block = (ir.action == BVM_INJ_BLOCK);
    const bool ssrf_block = contains_ssrf_url(&p->ssrf, body);
    bvm_request_ctx_t vctx{wp.tool_count > 0 ? wp.tool_names[0] : "chat", "agent", "/ws", 0.0, 0};
    bvm_hierarchy_result_t hres{};
    bvm_hierarchy_eval(&p->hierarchy, &vctx, 256, &hres);
    if (inj_block || ssrf_block || hres.effective_verdict == BVM_VERDICT_DENY) {
      p->blocked_total.fetch_add(1, std::memory_order_relaxed);
      const std::string rbody = inj_block ? "{\"error\":\"injection_blocked\"}"
                              : ssrf_block ? "{\"error\":\"ssrf_blocked\"}"
                              : "{\"error\":\"policy_deny\"}";
      bvm_http::send_resp(fd, 403, "Forbidden", rbody, "DENY", sign_receipt_hex(p, "DENY", rbody));
      record_latency_ns(p, elapsed_ns(t0));
      ::close(fd); return;
    }
    if (path == "/v1/verify") {
      const std::string ok_body = "{\"verdict\":\"ALLOW\",\"version\":\"1.0.0\"}";
      bvm_http::send_resp(fd, 200, "OK", ok_body, "ALLOW", sign_receipt_hex(p, "ALLOW", ok_body));
      record_latency_ns(p, elapsed_ns(t0));
      ::close(fd); return;
    }

    uint8_t cbuf[16384]{};
    size_t clen = 0;
    const uint64_t now_s = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    if (bvm_resp_cache_get(p->cache, tenant.c_str(),
                           reinterpret_cast<const uint8_t*>(body.data()), body.size(),
                           now_s, cbuf, sizeof(cbuf), &clen) == BVM_OK) {
      p->cache_hits.fetch_add(1, std::memory_order_relaxed);
      const std::string cached(reinterpret_cast<const char*>(cbuf), clen);
      bvm_http::send_resp(fd, 200, "OK", cached, "ALLOW", sign_receipt_hex(p, "ALLOW", cached));
      record_latency_ns(p, elapsed_ns(t0));
      ::close(fd); return;
    }

    bvm_stream_vault_t* sv = bvm_stream_vault_create(p->master_key, tenant.c_str());
    std::string redacted(body.size() + 2048u, '\0');
    size_t rlen = 0, flen = 0;
    bvm_stream_vault_redact_chunk(sv, body.data(), body.size(), redacted.data(), redacted.size(), &rlen);
    bvm_stream_vault_redact_flush(sv, redacted.data() + rlen, redacted.size() - rlen, &flen);
    redacted.resize(rlen + flen);

    int ustat = 0;
    std::string uresp;
    bool uok = bvm_http::forward_upstream(p->primary_host, p->primary_port, path, redacted, p->timeout_ms, ustat, uresp);
    if ((!uok || ustat >= 500) && !p->secondary_host.empty() && p->secondary_port > 0) {
      p->failovers_total.fetch_add(1, std::memory_order_relaxed);
      uok = bvm_http::forward_upstream(p->secondary_host, p->secondary_port, path, redacted, p->timeout_ms, ustat, uresp);
    }
    if (!uok) {
      bvm_stream_vault_destroy(sv);
      bvm_http::send_resp(fd, 502, "Bad Gateway", "{\"error\":\"upstream_unreachable\"}", "DENY", "");
      ::close(fd); return;
    }
    if (bvm_canary_scan_outbound(p->canary, uresp.data(), uresp.size()) == BVM_ERR_KILL_EXFIL) {
      bvm_stream_vault_destroy(sv);
      p->blocked_total.fetch_add(1, std::memory_order_relaxed);
      const std::string kb = "{\"error\":\"canary_exfil_killed\"}";
      bvm_http::send_resp(fd, 403, "Forbidden", kb, "DENY", sign_receipt_hex(p, "DENY", kb));
      ::close(fd); return;
    }
    std::string restored(uresp.size() + 2048u, '\0');
    size_t rl1 = 0, rl2 = 0;
    bvm_stream_vault_restore_chunk(sv, uresp.data(), uresp.size(), restored.data(), restored.size(), &rl1);
    bvm_stream_vault_restore_flush(sv, restored.data() + rl1, restored.size() - rl1, &rl2);
    restored.resize(rl1 + rl2);
    bvm_stream_vault_destroy(sv);
    if (ustat == 200) {
      bvm_resp_cache_put(p->cache, tenant.c_str(),
                         reinterpret_cast<const uint8_t*>(body.data()), body.size(),
                         reinterpret_cast<const uint8_t*>(restored.data()), restored.size(), now_s, 60);
    }
    bvm_http::send_resp(fd, ustat, ustat == 200 ? "OK" : "Error", restored, "ALLOW",
                        sign_receipt_hex(p, "ALLOW", restored));
    record_latency_ns(p, elapsed_ns(t0));
    ::close(fd); return;
  }
  send_simple_http(fd, 404, "Not Found", "{\"error\":\"not_found\"}", "application/json");
  ::close(fd);
}

}  // namespace bvm_proxy_int

extern "C" {

BVM_API int32_t bvm_net_proxy_stats(const bvm_net_proxy_t* p, bvm_proxy_stats_t* out) {
  if (p == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  out->requests_total = p->req_total.load(std::memory_order_relaxed);
  out->blocked_total = p->blocked_total.load(std::memory_order_relaxed);
  out->failovers_total = p->failovers_total.load(std::memory_order_relaxed);
  out->cache_hits = p->cache_hits.load(std::memory_order_relaxed);
  out->overloaded_503 = p->overloaded_503.load(std::memory_order_relaxed);
  const uint64_t n = std::min<uint64_t>(p->lat_idx.load(std::memory_order_relaxed), bvm_net_proxy::kLatRing);
  if (n > 0) {
    std::vector<double> vals;
    vals.reserve(n);
    for (uint64_t i = 0; i < n; ++i) vals.push_back(static_cast<double>(p->lat_ns[i].load(std::memory_order_relaxed)) / 1000.0);
    std::sort(vals.begin(), vals.end());
    out->p50_us = vals[n / 2];
    out->p99_us = vals[std::min<size_t>(n - 1, (n * 99) / 100)];
  }
  const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - p->start_tp).count();
  out->rps = elapsed > 1e-6 ? static_cast<double>(out->requests_total) / elapsed : 0.0;
  return BVM_OK;
}

}  // extern "C"
