#ifndef BVM_WIRE_H
#define BVM_WIRE_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_WIRE_MAX_TOOLS 8u
#define BVM_WIRE_PROMPT_CAP 1024u
#define BVM_WIRE_ARG_CAP 256u
#define BVM_SSE_LINE_CAP 4096u

typedef enum bvm_provider {
  BVM_PROVIDER_UNKNOWN = 0,
  BVM_PROVIDER_OPENAI = 1,
  BVM_PROVIDER_ANTHROPIC = 2,
  BVM_PROVIDER_GEMINI = 3,
  BVM_PROVIDER_MCP = 4
} bvm_provider_t;

typedef struct bvm_wire_parsed {
  uint8_t provider;
  uint8_t is_stream;
  uint8_t tool_count;
  uint8_t reserved;
  char model[64];
  char tenant_id[32];
  char idempotency_key[64];
  char rpc_method[48];
  char prompt[BVM_WIRE_PROMPT_CAP];
  size_t prompt_len;
  char tool_names[BVM_WIRE_MAX_TOOLS][48];
  char tool_args[BVM_WIRE_MAX_TOOLS][BVM_WIRE_ARG_CAP];
} bvm_wire_parsed_t;

typedef void (*bvm_sse_frame_cb)(const char* data, size_t len, int is_done, void* user_ctx);

typedef struct bvm_sse_parser {
  size_t len;
  char buf[BVM_SSE_LINE_CAP];
} bvm_sse_parser_t;

BVM_API int32_t bvm_wire_parse(const char* json, size_t json_len, bvm_wire_parsed_t* out);

BVM_API void bvm_sse_init(bvm_sse_parser_t* p);

BVM_API int32_t bvm_sse_feed(bvm_sse_parser_t* p,
                             const char* chunk, size_t chunk_len,
                             bvm_sse_frame_cb cb, void* user_ctx);

BVM_API int32_t bvm_sse_flush(bvm_sse_parser_t* p, bvm_sse_frame_cb cb, void* user_ctx);

#ifdef __cplusplus
}
#endif

#endif /* BVM_WIRE_H */
