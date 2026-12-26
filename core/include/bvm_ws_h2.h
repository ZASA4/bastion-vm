#ifndef BVM_WS_H2_H
#define BVM_WS_H2_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 6455 WebSocket opcodes & close codes */
#define BVM_WS_OP_CONT    0x0u
#define BVM_WS_OP_TEXT    0x1u
#define BVM_WS_OP_BIN     0x2u
#define BVM_WS_OP_CLOSE   0x8u
#define BVM_WS_OP_PING    0x9u
#define BVM_WS_OP_PONG    0xAu
#define BVM_WS_CLOSE_POLICY 1008u

/* RFC 7540 HTTP/2 frame types & error codes */
#define BVM_H2_FRAME_DATA         0x0u
#define BVM_H2_FRAME_HEADERS      0x1u
#define BVM_H2_FRAME_RST_STREAM   0x3u
#define BVM_H2_FRAME_SETTINGS     0x4u
#define BVM_H2_FRAME_PING         0x6u
#define BVM_H2_FRAME_GOAWAY       0x7u
#define BVM_H2_ERR_ENHANCE_CALM   0xBu

typedef struct bvm_ws_frame_s {
  uint8_t fin;
  uint8_t opcode;
  uint8_t masked;
  uint8_t mask_key[4];
  size_t payload_len;
  size_t consumed;
} bvm_ws_frame_t;

typedef struct bvm_h2_frame_s {
  uint32_t length;
  uint8_t type;
  uint8_t flags;
  uint32_t stream_id;
} bvm_h2_frame_t;

typedef struct bvm_ws_guard bvm_ws_guard_t;
typedef struct bvm_h2_guard bvm_h2_guard_t;

/* RFC 6455 Section 1.3 handshake key derivation. */
BVM_API int32_t bvm_ws_accept_key(const char* client_key, size_t key_len,
                                  char* out_b64, size_t out_cap, size_t* out_len);

/* Decode single RFC 6455 frame header and unmask payload in place into out_payload. */
BVM_API int32_t bvm_ws_decode_frame(const uint8_t* raw, size_t raw_len,
                                    bvm_ws_frame_t* out_hdr,
                                    uint8_t* out_payload, size_t out_cap);

/* Build Close frame (e.g. 1008 Policy Violation). */
BVM_API int32_t bvm_ws_build_close(uint16_t code, const char* reason,
                                   uint8_t* out, size_t out_cap, size_t* out_len);

/* Stateful WebSocket firewall (reassembly + StreamVault + Injection + Canary). */
BVM_API bvm_ws_guard_t* bvm_ws_guard_create(const uint8_t master_key[32], const char* tenant_id);
BVM_API void bvm_ws_guard_destroy(bvm_ws_guard_t* g);
BVM_API int32_t bvm_ws_guard_ingest_client(bvm_ws_guard_t* g, const uint8_t* raw, size_t raw_len,
                                           char* out_redacted, size_t out_cap, size_t* out_len,
                                           uint16_t* out_close_code);
BVM_API int32_t bvm_ws_guard_ingest_server(bvm_ws_guard_t* g, const uint8_t* raw, size_t raw_len,
                                           char* out_restored, size_t out_cap, size_t* out_len,
                                           uint16_t* out_close_code);

/* RFC 7540 HTTP/2 binary frame codec & CVE-2023-44487 Rapid-Reset guard. */
BVM_API int32_t bvm_h2_parse_frame(const uint8_t* raw, size_t raw_len, bvm_h2_frame_t* out);
BVM_API int32_t bvm_h2_encode_goaway(uint32_t last_stream_id, uint32_t err_code,
                                     uint8_t* out, size_t out_cap, size_t* out_len);
BVM_API bvm_h2_guard_t* bvm_h2_guard_create(uint32_t max_rst_per_window, uint64_t window_ms);
BVM_API void bvm_h2_guard_destroy(bvm_h2_guard_t* g);
BVM_API int32_t bvm_h2_guard_ingest(bvm_h2_guard_t* g, const bvm_h2_frame_t* f,
                                    uint64_t now_ms, int* out_send_goaway,
                                    uint32_t* out_err_code);

#ifdef __cplusplus
}
#endif

#endif /* BVM_WS_H2_H */
