#ifndef BVM_GRPC_H
#define BVM_GRPC_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_PB_WIRE_VARINT  0u
#define BVM_PB_WIRE_I64     1u
#define BVM_PB_WIRE_LEN     2u
#define BVM_PB_WIRE_I32     5u

#define BVM_PB_MAX_DEPTH    16u

#define BVM_EXTPROC_CONTINUE      0u
#define BVM_EXTPROC_MUTATE        1u
#define BVM_EXTPROC_IMMEDIATE_403 2u

#define BVM_GRPC_OK               0u
#define BVM_GRPC_INVALID_ARG      3u
#define BVM_GRPC_PERMISSION_DENIED 7u

typedef struct bvm_pb_field_s {
  uint32_t field_number;
  uint8_t wire_type;
  uint64_t varint_val;
  const uint8_t* bytes_ptr;
  size_t bytes_len;
} bvm_pb_field_t;

typedef struct bvm_hpack_hdr_s {
  char name[64];
  char value[256];
} bvm_hpack_hdr_t;

typedef struct bvm_extproc_decision_s {
  uint32_t action;          /* BVM_EXTPROC_* */
  uint32_t grpc_status;     /* BVM_GRPC_* */
  uint16_t http_status;     /* 200 or 403 */
  char mutated_body[4096];
  size_t mutated_len;
  char reason[96];
} bvm_extproc_decision_t;

/* Strict zero-copy Protobuf wire decoder with varint overflow & recursion depth cap. */
BVM_API int32_t bvm_pb_decode_next(const uint8_t* buf, size_t len, size_t* io_pos,
                                   uint32_t depth, bvm_pb_field_t* out_field);

/* Encode a length-delimited Protobuf field (wire type 2). */
BVM_API int32_t bvm_pb_encode_bytes(uint32_t field_number, const uint8_t* val, size_t val_len,
                                    uint8_t* out, size_t out_cap, size_t* io_pos);

/* RFC 7541 HPACK static table + literal header decoder (zero external deps). */
BVM_API int32_t bvm_hpack_decode(const uint8_t* buf, size_t len,
                                 bvm_hpack_hdr_t* out_hdrs, size_t max_hdrs,
                                 size_t* out_count);

/* gRPC 5-byte length-prefixed framing: [compressed:1B][length:4B BE][payload]. */
BVM_API int32_t bvm_grpc_frame_decode(const uint8_t* frame, size_t frame_len,
                                      uint8_t* out_compressed,
                                      const uint8_t** out_payload, size_t* out_len);

BVM_API int32_t bvm_grpc_frame_encode(uint8_t compressed, const uint8_t* payload, size_t len,
                                      uint8_t* out, size_t out_cap, size_t* out_len);

/* Envoy ext_proc security interceptor: inspects gRPC frame payload via Injection +
 * SSRF + Canary + PII Vault and produces ImmediateResponse(403) or BodyMutation. */
BVM_API int32_t bvm_grpc_inspect_extproc(const uint8_t master_key[32],
                                         const char* tenant_id,
                                         const uint8_t* grpc_frame, size_t frame_len,
                                         bvm_extproc_decision_t* out_dec,
                                         uint8_t* out_resp_frame, size_t resp_cap,
                                         size_t* out_resp_len);

#ifdef __cplusplus
}
#endif

#endif /* BVM_GRPC_H */
