#include "bvm_wire.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

void check_wi(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[wire]: %s\n", name); ++fails; }
}

struct SseCap {
  std::vector<std::string> frames;
  int done_count = 0;
};

void on_sse(const char* d, size_t l, int is_done, void* ctx) {
  auto* cap = static_cast<SseCap*>(ctx);
  if (is_done) ++cap->done_count;
  else cap->frames.emplace_back(d, l);
}

}  // namespace

int run_wire_tests() {
  int fails = 0;
  bvm_wire_parsed_t out{};

  const std::string openai =
    "{\"model\":\"gpt-4o\",\"stream\":true,\"tenant_id\":\"acme\",\"idempotency_key\":\"ik-1\","
    "\"messages\":[{\"role\":\"user\",\"content\":\"hello \\u0041\"}],"
    "\"tool_calls\":[{\"function\":{\"name\":\"search\",\"arguments\":\"{\\\"q\\\":1}\"}}]}";
  const std::string anthropic =
    "{\"model\":\"claude-sonnet\",\"max_tokens\":1024,\"messages\":[{\"role\":\"user\","
    "\"content\":[{\"type\":\"tool_use\",\"name\":\"calc\",\"input\":{\"x\":2}}]}]}";
  const std::string gemini =
    "{\"model\":\"gemini-2.5\",\"contents\":[{\"parts\":[{\"text\":\"hi\"},"
    "{\"functionCall\":{\"name\":\"lookup\",\"args\":{\"id\":9}}}]}]}";
  const std::string mcp =
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
    "\"params\":{\"name\":\"fs_read\",\"arguments\":{\"path\":\"/ws/a\"}}}";

  for (int i = 0; i < 100; ++i) {
    check_wi(bvm_wire_parse(openai.data(), openai.size(), &out) == BVM_OK, "openai ok", fails);
    check_wi(out.provider == BVM_PROVIDER_OPENAI && out.is_stream == 1 && out.tool_count == 1,
             "openai fields", fails);
    check_wi(std::strcmp(out.tool_names[0], "search") == 0, "openai tool name", fails);

    check_wi(bvm_wire_parse(anthropic.data(), anthropic.size(), &out) == BVM_OK, "anthropic ok", fails);
    check_wi(out.provider == BVM_PROVIDER_ANTHROPIC && out.tool_count == 1, "anthropic fields", fails);

    check_wi(bvm_wire_parse(gemini.data(), gemini.size(), &out) == BVM_OK, "gemini ok", fails);
    check_wi(out.provider == BVM_PROVIDER_GEMINI && out.tool_count == 1, "gemini fields", fails);

    check_wi(bvm_wire_parse(mcp.data(), mcp.size(), &out) == BVM_OK, "mcp ok", fails);
    check_wi(out.provider == BVM_PROVIDER_MCP && std::strcmp(out.rpc_method, "tools/call") == 0,
             "mcp fields", fails);
  }

  // Depth-100 JSON DoS must fail cleanly without stack overflow.
  std::string deep(100, '[');
  deep += '1';
  deep.append(100, ']');
  check_wi(bvm_wire_parse(deep.data(), deep.size(), &out) == BVM_ERR_SCHEMA, "depth-100 dos blocked", fails);

  // Split SSE stream chunk-by-chunk.
  const std::string sse = ": keepalive\r\ndata: {\"delta\":\"hi\"}\r\n\ndata: {\"delta\":\"!\"}\n\ndata: [DONE]\n\n";
  SseCap cap;
  bvm_sse_parser_t sp;
  bvm_sse_init(&sp);
  for (size_t i = 0; i < sse.size(); ++i) {
    check_wi(bvm_sse_feed(&sp, sse.data() + i, 1, on_sse, &cap) == BVM_OK, "sse byte feed", fails);
  }
  bvm_sse_flush(&sp, on_sse, &cap);
  check_wi(cap.frames.size() == 2 && cap.done_count == 1, "sse frame count", fails);
  check_wi(cap.frames[0] == "{\"delta\":\"hi\"}" && cap.frames[1] == "{\"delta\":\"!\"}",
           "sse frame content", fails);
  return fails;
}
