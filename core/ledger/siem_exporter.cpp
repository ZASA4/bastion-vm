#include "bvm_siem.h"
#include "bvm_crypto.h"

#include <atomic>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <string>

struct bvm_siem_queue {
  struct Slot {
    std::atomic<uint64_t> seq{0};
    bvm_siem_event_t ev{};
  };
  Slot slots[BVM_SIEM_QUEUE_CAP]{};
  std::atomic<uint64_t> head{0};
  std::atomic<uint64_t> tail{0};
  std::atomic<uint64_t> dropped{0};
};

namespace {

std::string escape_cef(const char* s, bool is_header) {
  std::string out;
  if (s == nullptr) return out;
  for (size_t i = 0; s[i] != '\0'; ++i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c == '\r' || c == '\n' || c < 0x20u || c == 0x7fu) {
      out.push_back(' ');
    } else if (c == '\\') {
      out += "\\\\";
    } else if (is_header && c == '|') {
      out += "\\|";
    } else if (!is_header && c == '=') {
      out += "\\=";
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

std::string escape_json(const char* s) {
  std::string out;
  if (s == nullptr) return out;
  for (size_t i = 0; s[i] != '\0'; ++i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c == '"') out += "\\\"";
    else if (c == '\\') out += "\\\\";
    else if (c == '\r') out += "\\r";
    else if (c == '\n') out += "\\n";
    else if (c == '\t') out += "\\t";
    else if (c < 0x20u || c == 0x7fu) out.push_back(' ');
    else out.push_back(static_cast<char>(c));
  }
  return out;
}

int32_t copy_out(const std::string& s, char* out, size_t out_cap, size_t* out_len) {
  if (out_len != nullptr) *out_len = s.size();
  if (out == nullptr || s.size() + 1u > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  if (!s.empty()) std::memcpy(out, s.data(), s.size());
  out[s.size()] = '\0';
  return BVM_OK;
}

const char* verdict_str(uint8_t v) {
  if (v == 0) return "ALLOW";
  if (v == 2) return "REQUIRE_APPROVAL";
  return "DENY";
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_siem_format_cef_rfc5424(const bvm_siem_event_t* ev,
                                            char* out, size_t out_cap,
                                            size_t* out_len) {
  if (ev == nullptr || out_len == nullptr) return BVM_ERR_INVALID_ARG;
  const int sev = ev->severity <= 10 ? static_cast<int>(ev->severity) : 10;
  const int pri = 13 * 8 + (sev >= 8 ? 2 : sev >= 5 ? 4 : 6);
  const std::string h_rule = escape_cef(ev->rule, true);
  const std::string h_id = escape_cef(ev->event_id, true);
  const std::string e_ten = escape_cef(ev->tenant, false);
  const std::string e_tool = escape_cef(ev->tool, false);
  const std::string e_msg = escape_cef(ev->message, false);
  char buf[1024]{};
  std::snprintf(buf, sizeof(buf),
                "<%d>1 %" PRIu64 " bastion-vm bastion-proxy - %s - "
                "CEF:0|BastionVM|EnterpriseAppliance|1.0.0|%s|%s|%d|"
                "verdict=%s tenant=%s tool=%s msg=%s",
                pri, ev->timestamp_epoch, h_id.c_str(),
                h_id.c_str(), h_rule.c_str(), sev,
                verdict_str(ev->verdict), e_ten.c_str(), e_tool.c_str(), e_msg.c_str());
  return copy_out(buf, out, out_cap, out_len);
}

BVM_API int32_t bvm_siem_format_otlp_json(const bvm_siem_event_t* ev,
                                          char* out, size_t out_cap,
                                          size_t* out_len) {
  if (ev == nullptr || out_len == nullptr) return BVM_ERR_INVALID_ARG;
  const std::string j_ten = escape_json(ev->tenant);
  const std::string j_id = escape_json(ev->event_id);
  const std::string j_rule = escape_json(ev->rule);
  const std::string j_tool = escape_json(ev->tool);
  const std::string j_msg = escape_json(ev->message);
  char buf[1280]{};
  std::snprintf(buf, sizeof(buf),
                "{\"resourceLogs\":[{\"resource\":{\"attributes\":["
                "{\"key\":\"service.name\",\"value\":{\"stringValue\":\"bastion-vm\"}},"
                "{\"key\":\"service.version\",\"value\":{\"stringValue\":\"1.0.0\"}}]},"
                "\"scopeLogs\":[{\"logRecords\":[{\"timeUnixNano\":\"%" PRIu64 "000000000\","
                "\"severityNumber\":%u,\"body\":{\"stringValue\":\"%s\"},"
                "\"attributes\":["
                "{\"key\":\"bastion.event_id\",\"value\":{\"stringValue\":\"%s\"}},"
                "{\"key\":\"bastion.tenant\",\"value\":{\"stringValue\":\"%s\"}},"
                "{\"key\":\"bastion.rule\",\"value\":{\"stringValue\":\"%s\"}},"
                "{\"key\":\"bastion.tool\",\"value\":{\"stringValue\":\"%s\"}},"
                "{\"key\":\"bastion.verdict\",\"value\":{\"stringValue\":\"%s\"}}]}]}]}",
                ev->timestamp_epoch,
                static_cast<unsigned>(ev->severity >= 8 ? 17 : ev->severity >= 5 ? 13 : 9),
                j_msg.c_str(), j_id.c_str(), j_ten.c_str(),
                j_rule.c_str(), j_tool.c_str(), verdict_str(ev->verdict));
  return copy_out(buf, out, out_cap, out_len);
}

BVM_API int32_t bvm_siem_sign_webhook(const uint8_t secret[32],
                                      const char* body, size_t body_len,
                                      char out_header[80]) {
  if (secret == nullptr || out_header == nullptr || (body_len > 0 && body == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  uint8_t mac[32]{};
  const int32_t st = bvm_hmac_sha256(secret, 32, reinterpret_cast<const uint8_t*>(body), body_len, mac);
  if (st != BVM_OK) return st;
  static const char H[] = "0123456789abcdef";
  std::memcpy(out_header, "sha256=", 7);
  for (int i = 0; i < 32; ++i) {
    out_header[7 + i * 2] = H[(mac[i] >> 4) & 0xf];
    out_header[7 + i * 2 + 1] = H[mac[i] & 0xf];
  }
  out_header[71] = '\0';
  return BVM_OK;
}

BVM_API bvm_siem_queue_t* bvm_siem_queue_create(void) {
  auto* q = new bvm_siem_queue();
  for (uint64_t i = 0; i < BVM_SIEM_QUEUE_CAP; ++i) {
    q->slots[i].seq.store(i, std::memory_order_relaxed);
  }
  return q;
}

BVM_API void bvm_siem_queue_destroy(bvm_siem_queue_t* q) { delete q; }

// Bounded lock-free MPMC ring queue (Vyukov sequence algorithm).
BVM_API int32_t bvm_siem_queue_push(bvm_siem_queue_t* q, const bvm_siem_event_t* ev) {
  if (q == nullptr || ev == nullptr) return BVM_ERR_INVALID_ARG;
  uint64_t pos = q->tail.load(std::memory_order_relaxed);
  for (;;) {
    auto& slot = q->slots[pos % BVM_SIEM_QUEUE_CAP];
    const uint64_t seq = slot.seq.load(std::memory_order_acquire);
    const int64_t diff = static_cast<int64_t>(seq) - static_cast<int64_t>(pos);
    if (diff == 0) {
      if (q->tail.compare_exchange_weak(pos, pos + 1u, std::memory_order_relaxed)) {
        slot.ev = *ev;
        slot.seq.store(pos + 1u, std::memory_order_release);
        return BVM_OK;
      }
    } else if (diff < 0) {
      q->dropped.fetch_add(1u, std::memory_order_relaxed);
      return BVM_ERR_BUFFER_TOO_SMALL;
    } else {
      pos = q->tail.load(std::memory_order_relaxed);
    }
  }
}

BVM_API int32_t bvm_siem_queue_pop(bvm_siem_queue_t* q, bvm_siem_event_t* out) {
  if (q == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  uint64_t pos = q->head.load(std::memory_order_relaxed);
  for (;;) {
    auto& slot = q->slots[pos % BVM_SIEM_QUEUE_CAP];
    const uint64_t seq = slot.seq.load(std::memory_order_acquire);
    const int64_t diff = static_cast<int64_t>(seq) - static_cast<int64_t>(pos + 1u);
    if (diff == 0) {
      if (q->head.compare_exchange_weak(pos, pos + 1u, std::memory_order_relaxed)) {
        *out = slot.ev;
        slot.seq.store(pos + BVM_SIEM_QUEUE_CAP, std::memory_order_release);
        return BVM_OK;
      }
    } else if (diff < 0) {
      return BVM_ERR_NOT_FOUND;
    } else {
      pos = q->head.load(std::memory_order_relaxed);
    }
  }
}

BVM_API uint64_t bvm_siem_queue_dropped(const bvm_siem_queue_t* q) {
  return q ? q->dropped.load(std::memory_order_relaxed) : 0;
}

}  // extern "C"
