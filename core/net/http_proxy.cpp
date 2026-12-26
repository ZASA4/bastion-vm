#include "net/http_codec.hpp"
#include "net/proxy_internal.hpp"
#include "bvm_injection.h"
#include "bvm_post.h"
#include "bvm_stream_vault.h"
#include "bvm_wire.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

std::string sign_receipt_hex(const bvm_net_proxy_t* p, const std::string& verdict, const std::string& body) {
  uint8_t digest[32]{}, sig[64]{};
  std::string msg;
  msg.reserve(verdict.size() + 1 + body.size());
  msg += verdict; msg += ':'; msg += body;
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

std::string format_prom_metrics(const bvm_net_proxy_t* p) {
  char buf[512]{};
  std::snprintf(buf, sizeof(buf),
    "# TYPE bvm_requests_total counter\nbvm_requests_total %llu\n"
    "# TYPE bvm_blocked_total counter\nbvm_blocked_total %llu\n"
    "# TYPE bvm_cache_hits_total counter\nbvm_cache_hits_total %llu\n"
    "# TYPE bvm_failovers_total counter\nbvm_failovers_total %llu\n"
    "# TYPE bvm_overloaded_503_total counter\nbvm_overloaded_503_total %llu\n",
    static_cast<unsigned long long>(p->req_total.load(std::memory_order_relaxed)),
    static_cast<unsigned long long>(p->blocked_total.load(std::memory_order_relaxed)),
    static_cast<unsigned long long>(p->cache_hits.load(std::memory_order_relaxed)),
    static_cast<unsigned long long>(p->failovers_total.load(std::memory_order_relaxed)),
    static_cast<unsigned long long>(p->overloaded_503.load(std::memory_order_relaxed)));
  return std::string(buf);
}
}  // namespace
namespace bvm_proxy_int {
void send_simple_http(int fd, int code, const char* reason, const char* body, const char* ctype) {
  bvm_http::send_resp(fd, code, reason, body ? body : "", "", "", ctype, false);
}
void record_latency_ns(bvm_net_proxy_t* p, uint64_t ns) {
  p->lat_ns[p->lat_idx.fetch_add(1, std::memory_order_relaxed) % bvm_net_proxy::kLatRing].store(ns, std::memory_order_relaxed);
}

void handle_client_fd(bvm_net_proxy_t* p, int fd) {
  bvm_http::set_tcp_nodelay(fd);
  bvm_http::set_sock_timeout(fd, p->timeout_ms);
  std::string rx_buf;
  rx_buf.reserve(4096u);
  size_t consumed = 0u;
  std::string_view head_sv, body_sv;
  for (int ka_iter = 0; ka_iter < 10000; ++ka_iter) {
    if (!bvm_http::read_http_msg_sv(fd, rx_buf, consumed, head_sv, body_sv, p->timeout_ms)) break;
    const auto t0 = std::chrono::steady_clock::now();
    const bool ka = bvm_http::want_keep_alive_sv(head_sv);
    p->req_total.fetch_add(1, std::memory_order_relaxed);

    const size_t sp1 = head_sv.find(' '), sp2 = sp1 == std::string_view::npos ? std::string_view::npos : head_sv.find(' ', sp1 + 1);
    if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
      send_simple_http(fd, 400, "Bad Request", "{\"error\":\"bad_http\"}", "application/json"); break;
    }
    const std::string_view method = head_sv.substr(0, sp1);
    const std::string_view path = head_sv.substr(sp1 + 1, sp2 - sp1 - 1);

    if (method == "GET" && (path == "/health" || path == "/healthz")) {
      bvm_http::send_resp(fd, 200, "OK", "{\"status\":\"ok\",\"version\":\"1.0.0\"}", "ALLOW", "", "application/json", ka);
      record_latency_ns(p, elapsed_ns(t0)); if (!ka) break; else continue;
    }
    if (method == "POST" && path == "/v1/verify" && !p->auth_enabled && body_sv.size() <= 4u &&
        bvm_http::find_ci(head_sv, "x-bastion-request-hybrid-sig") == std::string_view::npos) {
      send_signed_resp_fast(p, fd, 200, "OK", "{\"verdict\":\"ALLOW\",\"version\":\"1.0.0\"}", "ALLOW", ka);
      record_latency_ns(p, elapsed_ns(t0)); if (!ka) break; else continue;
    }
    if (method == "GET" && path == "/readyz") {
      int ok = p->post_ok.load(std::memory_order_acquire);
      if (ok < 0) { bvm_post_report_t rep{}; ok = (bvm_post_run(p->signer_sk, &rep) == BVM_OK) ? 1 : 0; p->post_ok.store(ok, std::memory_order_release); }
      bvm_http::send_resp(fd, ok ? 200 : 503, ok ? "OK" : "Service Unavailable",
                          ok ? "{\"ready\":true,\"post_ok\":true,\"version\":\"1.0.0\"}" : "{\"ready\":false,\"post_ok\":false}",
                          ok ? "ALLOW" : "DENY", "", "application/json", ka);
      record_latency_ns(p, elapsed_ns(t0)); if (!ka) break; else continue;
    }
    if (method == "GET" && path == "/metrics") {
      bvm_http::send_resp(fd, 200, "OK", format_prom_metrics(p), "", "", "text/plain; version=0.0.4", ka);
      record_latency_ns(p, elapsed_ns(t0)); if (!ka) break; else continue;
    }
    if (!check_proxy_auth_sv(p, head_sv)) {
      p->blocked_total.fetch_add(1, std::memory_order_relaxed);
      send_signed_resp_fast(p, fd, 401, "Unauthorized", "{\"error\":\"unauthorized\"}", "DENY", false);
      record_latency_ns(p, elapsed_ns(t0)); break;
    }
    if (handle_gold_route(p, fd, method, path, body_sv, head_sv, ka)) {
      record_latency_ns(p, elapsed_ns(t0));
      if (!ka) break; else continue;
    }
    const std::string head(head_sv), body(body_sv), path_s(path);
    if (method == "GET" && path == "/v1/realtime") {
      handle_ws_realtime(p, fd, head); record_latency_ns(p, elapsed_ns(t0)); break;
    }
    if (method == "POST" && path == "/v1/mcp") {
      handle_mcp_request(p, fd, body, head, ka); record_latency_ns(p, elapsed_ns(t0));
      if (!ka) break; else continue;
    }
    if (method == "POST" && path == "/v1/verify-batch") {
      handle_verify_batch(p, fd, body, ka); record_latency_ns(p, elapsed_ns(t0));
      if (!ka) break; else continue;
    }
    if (method == "POST" && (path == "/v1/verify" || path == "/v1/chat/completions" || path == "/v1/messages")) {
      bvm_wire_parsed_t wp{};
      bvm_wire_parse(body.data(), body.size(), &wp);
      const std::string scan_text = wp.prompt_len > 0 ? std::string(wp.prompt, wp.prompt_len) : body;
      const std::string tenant = wp.tenant_id[0] != '\0' ? wp.tenant_id : "default";
      bvm_inj_result_t ir{}; bvm_injection_scan(scan_text.data(), scan_text.size(), &ir);
      const bool inj_block = (ir.action == BVM_INJ_BLOCK), ssrf_block = contains_ssrf_url(&p->ssrf, body);
      const char* ast_err = nullptr; const bool ast_ok = check_ast_body(body, ast_err);
      bvm_request_ctx_t vctx{wp.tool_count > 0 ? wp.tool_names[0] : "chat", "agent", "/ws", 0.0, 0};
      bvm_hierarchy_result_t hres{}; bvm_hierarchy_eval(&p->hierarchy, &vctx, 256, &hres);
      bvm_exec_result_t jres{};
      const bool jit_deny = p->root_jit && bvm_jit_exec(p->root_jit, &vctx, 256, &jres) == BVM_OK && jres.verdict == BVM_VERDICT_DENY;
      if (inj_block || ssrf_block || !ast_ok || hres.effective_verdict == BVM_VERDICT_DENY || jit_deny) {
        p->blocked_total.fetch_add(1, std::memory_order_relaxed);
        const std::string rbody = inj_block ? "{\"error\":\"injection_blocked\"}"
                                : ssrf_block ? "{\"error\":\"ssrf_blocked\"}"
                                : !ast_ok ? ast_err : "{\"error\":\"policy_deny\"}";
        send_signed_resp(p, fd, 403, "Forbidden", rbody, "DENY", head, ka);
        record_latency_ns(p, elapsed_ns(t0));
        if (!ka) break; else continue;
      }
      if (path == "/v1/verify") {
        const std::string ok_body = "{\"verdict\":\"ALLOW\",\"version\":\"1.0.0\"}";
        send_signed_resp(p, fd, 200, "OK", ok_body, "ALLOW", head, ka);
        record_latency_ns(p, elapsed_ns(t0));
        if (!ka) break; else continue;
      }
      if (wp.is_stream || body.find("\"stream\":true") != std::string::npos || body.find("\"stream\": true") != std::string::npos) {
        handle_sse_stream(p, fd, path_s, body, tenant);
        record_latency_ns(p, elapsed_ns(t0));
        break;
      }
      uint8_t cbuf[16384]{}; size_t clen = 0;
      const uint64_t now_s = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
      if (bvm_resp_cache_get(p->cache, tenant.c_str(),
                             reinterpret_cast<const uint8_t*>(body.data()), body.size(),
                             now_s, cbuf, sizeof(cbuf), &clen) == BVM_OK) {
        p->cache_hits.fetch_add(1, std::memory_order_relaxed);
        const std::string cached(reinterpret_cast<const char*>(cbuf), clen);
        bvm_http::send_resp(fd, 200, "OK", cached, "ALLOW", sign_receipt_hex(p, "ALLOW", cached), "application/json", ka);
        record_latency_ns(p, elapsed_ns(t0));
        if (!ka) break; else continue;
      }
      bvm_stream_vault_t* sv = bvm_stream_vault_create(p->master_key, tenant.c_str());
      std::string redacted(body.size() + 2048u, '\0'); size_t rlen = 0, flen = 0;
      bvm_stream_vault_redact_chunk(sv, body.data(), body.size(), redacted.data(), redacted.size(), &rlen);
      bvm_stream_vault_redact_flush(sv, redacted.data() + rlen, redacted.size() - rlen, &flen);
      redacted.resize(rlen + flen);
      int ustat = 0; std::string uresp;
      bool uok = bvm_http::forward_upstream(p->primary_host, p->primary_port, path_s, redacted, p->timeout_ms, ustat, uresp);
      if ((!uok || ustat >= 500) && !p->secondary_host.empty() && p->secondary_port > 0) {
        p->failovers_total.fetch_add(1, std::memory_order_relaxed);
        uok = bvm_http::forward_upstream(p->secondary_host, p->secondary_port, path_s, redacted, p->timeout_ms, ustat, uresp);
      }
      if (!uok) {
        bvm_stream_vault_destroy(sv);
        bvm_http::send_resp(fd, 502, "Bad Gateway", "{\"error\":\"upstream_unreachable\"}", "DENY", "", "application/json", false);
        break;
      }
      if (bvm_canary_scan_outbound(p->canary, uresp.data(), uresp.size()) == BVM_ERR_KILL_EXFIL) {
        bvm_stream_vault_destroy(sv);
        p->blocked_total.fetch_add(1, std::memory_order_relaxed);
        const std::string kb = "{\"error\":\"canary_exfil_killed\"}";
        bvm_http::send_resp(fd, 403, "Forbidden", kb, "DENY", sign_receipt_hex(p, "DENY", kb), "application/json", false);
        break;
      }
      std::string restored(uresp.size() + 2048u, '\0'); size_t rl1 = 0, rl2 = 0;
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
                          sign_receipt_hex(p, "ALLOW", restored), "application/json", ka);
      record_latency_ns(p, elapsed_ns(t0));
      if (!ka) break; else continue;
    }
    send_simple_http(fd, 404, "Not Found", "{\"error\":\"not_found\"}", "application/json");
    break;
  }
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
