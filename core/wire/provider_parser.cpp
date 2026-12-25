#include "bvm_wire.h"

#include <cctype>
#include <cstring>
#include <string>

namespace {

constexpr int kMaxWireDepth = 32;

inline void copy_c(char* dst, size_t cap, const std::string& src) {
  if (cap == 0) return;
  const size_t n = src.size() < cap - 1u ? src.size() : cap - 1u;
  if (n > 0) std::memcpy(dst, src.data(), n);
  dst[n] = '\0';
}

inline void append_prompt(bvm_wire_parsed_t* out, const std::string& txt) {
  if (txt.empty() || out->prompt_len + 1u >= BVM_WIRE_PROMPT_CAP) return;
  if (out->prompt_len > 0 && out->prompt_len + 2u < BVM_WIRE_PROMPT_CAP) {
    out->prompt[out->prompt_len++] = '\n';
  }
  const size_t avail = (BVM_WIRE_PROMPT_CAP - 1u) - out->prompt_len;
  const size_t cp = txt.size() < avail ? txt.size() : avail;
  if (cp > 0) std::memcpy(out->prompt + out->prompt_len, txt.data(), cp);
  out->prompt_len += cp;
  out->prompt[out->prompt_len] = '\0';
}

struct WireScanner {
  const char* s;
  size_t n;
  size_t p = 0;
  bvm_wire_parsed_t* out;
  bool has_jsonrpc2 = false;
  bool has_contents = false;
  bool has_messages = false;
  bool has_max_tokens = false;
  bool has_tool_use = false;
  bool has_fn_call = false;
  std::string pending_tool_name;
  std::string last_key;

  void ws() {
    while (p < n && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) ++p;
  }

  bool read_str(std::string& dst, bool capture) {
    if (p >= n || s[p] != '"') return false;
    ++p;
    if (capture) dst.clear();
    while (p < n) {
      const char c = s[p++];
      if (c == '"') return true;
      if (static_cast<unsigned char>(c) < 0x20u) return false;
      if (c == '\\') {
        if (p >= n) return false;
        const char e = s[p++];
        if (e == 'u') {
          if (p + 4 > n) return false;
          for (int i = 0; i < 4; ++i) {
            if (!std::isxdigit(static_cast<unsigned char>(s[p + i]))) return false;
          }
          p += 4;
          if (capture && dst.size() < 2048u) dst.push_back('?');
        } else {
          if (capture && dst.size() < 2048u) {
            dst.push_back(e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e);
          }
        }
      } else if (capture && dst.size() < 2048u) {
        dst.push_back(c);
      }
    }
    return false;
  }

  bool capture_raw(size_t start, int depth, std::string& raw) {
    if (!scan_value(depth, "")) return false;
    const size_t len = (p > start) ? (p - start) : 0;
    const size_t cp = len < 2048u ? len : 2048u;
    if (cp > 0) raw.assign(s + start, cp);
    return true;
  }

  bool scan_value(int depth, const std::string& key) {
    if (depth > kMaxWireDepth) return false;
    ws();
    if (p >= n) return false;
    const char c = s[p];
    if (c == '"') {
      std::string val;
      if (!read_str(val, true)) return false;
      if (key == "jsonrpc" && val == "2.0") has_jsonrpc2 = true;
      else if (key == "model" && out->model[0] == '\0') copy_c(out->model, sizeof(out->model), val);
      else if (key == "tenant_id" && out->tenant_id[0] == '\0') copy_c(out->tenant_id, sizeof(out->tenant_id), val);
      else if (key == "idempotency_key" && out->idempotency_key[0] == '\0') {
        copy_c(out->idempotency_key, sizeof(out->idempotency_key), val);
      } else if (key == "method" && out->rpc_method[0] == '\0') {
        copy_c(out->rpc_method, sizeof(out->rpc_method), val);
      } else if (key == "type" && val == "tool_use") {
        has_tool_use = true;
      } else if (key == "content" || key == "text") {
        append_prompt(out, val);
      } else if (key == "name") {
        pending_tool_name = val;
        if (out->tool_count < BVM_WIRE_MAX_TOOLS &&
            (last_key == "function" || last_key == "functionCall" ||
             last_key == "params" || last_key == "tool_use" || has_tool_use || has_fn_call)) {
          copy_c(out->tool_names[out->tool_count], 48, val);
          ++out->tool_count;
        }
      } else if (key == "arguments" && out->tool_count > 0) {
        copy_c(out->tool_args[out->tool_count - 1u], BVM_WIRE_ARG_CAP, val);
      }
      return true;
    }
    if (c == 't' && p + 4 <= n && std::memcmp(s + p, "true", 4) == 0) {
      if (key == "stream") out->is_stream = 1u;
      p += 4; return true;
    }
    if (c == 'f' && p + 5 <= n && std::memcmp(s + p, "false", 5) == 0) { p += 5; return true; }
    if (c == 'n' && p + 4 <= n && std::memcmp(s + p, "null", 4) == 0) { p += 4; return true; }
    if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
      if (s[p] == '-') ++p;
      if (p >= n || !std::isdigit(static_cast<unsigned char>(s[p]))) return false;
      while (p < n && std::isdigit(static_cast<unsigned char>(s[p]))) ++p;
      if (p < n && s[p] == '.') {
        ++p;
        if (p >= n || !std::isdigit(static_cast<unsigned char>(s[p]))) return false;
        while (p < n && std::isdigit(static_cast<unsigned char>(s[p]))) ++p;
      }
      if (p < n && (s[p] == 'e' || s[p] == 'E')) {
        ++p;
        if (p < n && (s[p] == '+' || s[p] == '-')) ++p;
        if (p >= n || !std::isdigit(static_cast<unsigned char>(s[p]))) return false;
        while (p < n && std::isdigit(static_cast<unsigned char>(s[p]))) ++p;
      }
      return true;
    }
    if (c == '[') {
      ++p; ws();
      if (p < n && s[p] == ']') { ++p; return true; }
      for (;;) {
        if (!scan_value(depth + 1, "")) return false;
        ws();
        if (p < n && s[p] == ',') { ++p; continue; }
        if (p < n && s[p] == ']') { ++p; return true; }
        return false;
      }
    }
    if (c == '{') {
      const std::string saved_last = last_key;
      last_key = key;
      ++p; ws();
      if (p < n && s[p] == '}') { ++p; last_key = saved_last; return true; }
      for (;;) {
        ws();
        std::string k;
        if (!read_str(k, true)) return false;
        ws();
        if (p >= n || s[p] != ':') return false;
        ++p;
        if (k == "contents") has_contents = true;
        else if (k == "messages") has_messages = true;
        else if (k == "max_tokens") has_max_tokens = true;
        else if (k == "functionCall") has_fn_call = true;
        ws();
        if ((k == "arguments" || k == "input" || k == "args") && p < n && s[p] == '{') {
          std::string raw;
          if (!capture_raw(p, depth + 1, raw)) return false;
          if (out->tool_count > 0) copy_c(out->tool_args[out->tool_count - 1u], BVM_WIRE_ARG_CAP, raw);
        } else {
          if (!scan_value(depth + 1, k)) return false;
        }
        ws();
        if (p < n && s[p] == ',') { ++p; continue; }
        if (p < n && s[p] == '}') { ++p; last_key = saved_last; return true; }
        return false;
      }
    }
    return false;
  }
};

void emit_sse_line(const char* line, size_t len, bvm_sse_frame_cb cb, void* user_ctx) {
  if (len > 0 && line[len - 1] == '\r') --len;
  if (len == 0 || line[0] == ':') return;
  if (len >= 5 && std::memcmp(line, "data:", 5) == 0) {
    size_t off = 5;
    if (off < len && line[off] == ' ') ++off;
    const char* d = line + off;
    const size_t dl = len - off;
    const int is_done = (dl == 6 && std::memcmp(d, "[DONE]", 6) == 0) ? 1 : 0;
    cb(d, dl, is_done, user_ctx);
  }
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_wire_parse(const char* json, size_t json_len, bvm_wire_parsed_t* out) {
  if (out == nullptr || (json_len > 0 && json == nullptr)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  WireScanner sc{};
  sc.s = json;
  sc.n = json_len;
  sc.out = out;
  if (!sc.scan_value(0, "")) return BVM_ERR_SCHEMA;
  sc.ws();
  if (sc.p != sc.n) return BVM_ERR_SCHEMA;
  if (sc.has_jsonrpc2 && out->rpc_method[0] != '\0') out->provider = BVM_PROVIDER_MCP;
  else if (sc.has_contents || sc.has_fn_call) out->provider = BVM_PROVIDER_GEMINI;
  else if (sc.has_tool_use || (sc.has_max_tokens && sc.has_messages)) out->provider = BVM_PROVIDER_ANTHROPIC;
  else if (sc.has_messages || out->model[0] != '\0') out->provider = BVM_PROVIDER_OPENAI;
  return BVM_OK;
}

BVM_API void bvm_sse_init(bvm_sse_parser_t* p) {
  if (p == nullptr) return;
  std::memset(p, 0, sizeof(*p));
}

BVM_API int32_t bvm_sse_feed(bvm_sse_parser_t* p, const char* chunk, size_t chunk_len,
                             bvm_sse_frame_cb cb, void* user_ctx) {
  if (p == nullptr || cb == nullptr || (chunk_len > 0 && chunk == nullptr)) return BVM_ERR_INVALID_ARG;
  for (size_t i = 0; i < chunk_len; ++i) {
    const char c = chunk[i];
    if (c == '\n') {
      emit_sse_line(p->buf, p->len, cb, user_ctx);
      p->len = 0;
    } else {
      if (p->len + 1u >= BVM_SSE_LINE_CAP) return BVM_ERR_BUFFER_TOO_SMALL;
      p->buf[p->len++] = c;
    }
  }
  return BVM_OK;
}

BVM_API int32_t bvm_sse_flush(bvm_sse_parser_t* p, bvm_sse_frame_cb cb, void* user_ctx) {
  if (p == nullptr || cb == nullptr) return BVM_ERR_INVALID_ARG;
  if (p->len > 0) {
    emit_sse_line(p->buf, p->len, cb, user_ctx);
    p->len = 0;
  }
  return BVM_OK;
}

}  // extern "C"
