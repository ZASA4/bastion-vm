#include "bvm_grpc.h"
#include "bvm_injection.h"
#include "bvm_ssrf.h"
#include "bvm_stream_vault.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

bool contains_ssrf(const std::string& body) {
  bvm_ssrf_policy_t pol{};
  bvm_ssrf_policy_init(&pol, 0);
  static const char* const kSch[] = {"http://", "https://", "file://", "gopher://"};
  for (const char* s : kSch) {
    size_t p = 0;
    while ((p = body.find(s, p)) != std::string::npos) {
      size_t e = p;
      while (e < body.size() && body[e] != ' ' && body[e] != '"' && body[e] != '\n' && body[e] != '}') ++e;
      if (bvm_ssrf_check(&pol, body.data() + p, e - p) == BVM_ERR_SSRF) return true;
      p = e;
    }
  }
  return false;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_grpc_frame_decode(const uint8_t* frame, size_t frame_len,
                                      uint8_t* out_compressed,
                                      const uint8_t** out_payload, size_t* out_len) {
  if (!frame || frame_len < 5u || !out_compressed || !out_payload || !out_len) return BVM_ERR_INVALID_ARG;
  if (frame[0] > 1u) return BVM_ERR_SCHEMA;
  const uint32_t plen = (static_cast<uint32_t>(frame[1]) << 24) |
                        (static_cast<uint32_t>(frame[2]) << 16) |
                        (static_cast<uint32_t>(frame[3]) << 8) |
                        static_cast<uint32_t>(frame[4]);
  if (plen > 16777216u || 5u + plen > frame_len) return BVM_ERR_SCHEMA;
  *out_compressed = frame[0];
  *out_payload = frame + 5u;
  *out_len = plen;
  return BVM_OK;
}

BVM_API int32_t bvm_grpc_frame_encode(uint8_t compressed, const uint8_t* payload, size_t len,
                                      uint8_t* out, size_t out_cap, size_t* out_len) {
  if (!out || !out_len || compressed > 1u || (len > 0u && !payload) || len > 16777216u) {
    return BVM_ERR_INVALID_ARG;
  }
  if (5u + len > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  out[0] = compressed;
  out[1] = static_cast<uint8_t>((len >> 24) & 0xffu);
  out[2] = static_cast<uint8_t>((len >> 16) & 0xffu);
  out[3] = static_cast<uint8_t>((len >> 8) & 0xffu);
  out[4] = static_cast<uint8_t>(len & 0xffu);
  if (len > 0u) std::memcpy(out + 5u, payload, len);
  *out_len = 5u + len;
  return BVM_OK;
}

BVM_API int32_t bvm_grpc_inspect_extproc(const uint8_t master_key[32],
                                         const char* tenant_id,
                                         const uint8_t* grpc_frame, size_t frame_len,
                                         bvm_extproc_decision_t* out_dec,
                                         uint8_t* out_resp_frame, size_t resp_cap,
                                         size_t* out_resp_len) {
  if (!master_key || !out_dec || !out_resp_frame || !out_resp_len) return BVM_ERR_INVALID_ARG;
  std::memset(out_dec, 0, sizeof(*out_dec));
  uint8_t comp = 0u;
  const uint8_t* payload = nullptr;
  size_t plen = 0u;
  if (bvm_grpc_frame_decode(grpc_frame, frame_len, &comp, &payload, &plen) != BVM_OK) {
    out_dec->action = BVM_EXTPROC_IMMEDIATE_403;
    out_dec->grpc_status = BVM_GRPC_INVALID_ARG;
    out_dec->http_status = 403u;
    std::snprintf(out_dec->reason, sizeof(out_dec->reason), "malformed_grpc_frame");
    const uint8_t err_pb[] = {0x08, 0x03};
    return bvm_grpc_frame_encode(0u, err_pb, sizeof(err_pb), out_resp_frame, resp_cap, out_resp_len);
  }
  // Extract field #1 (body bytes) if protobuf-wrapped, else treat payload directly as body text.
  std::string body;
  size_t pos = 0u;
  bvm_pb_field_t fld{};
  if (plen > 0u && bvm_pb_decode_next(payload, plen, &pos, 0u, &fld) == BVM_OK &&
      fld.field_number == 1u && fld.wire_type == BVM_PB_WIRE_LEN && fld.bytes_ptr != nullptr) {
    body.assign(reinterpret_cast<const char*>(fld.bytes_ptr), fld.bytes_len);
  } else if (plen > 0u) {
    body.assign(reinterpret_cast<const char*>(payload), plen);
  }

  bvm_inj_result_t ir{};
  bvm_injection_scan(body.data(), body.size(), &ir);
  if (ir.action == BVM_INJ_BLOCK || contains_ssrf(body)) {
    out_dec->action = BVM_EXTPROC_IMMEDIATE_403;
    out_dec->grpc_status = BVM_GRPC_PERMISSION_DENIED;
    out_dec->http_status = 403u;
    std::snprintf(out_dec->reason, sizeof(out_dec->reason), "%s",
                  ir.action == BVM_INJ_BLOCK ? "injection_blocked" : "ssrf_blocked");
    uint8_t pb[128]{};
    size_t pp = 0u;
    bvm_pb_encode_bytes(1u, reinterpret_cast<const uint8_t*>(out_dec->reason),
                        std::strlen(out_dec->reason), pb, sizeof(pb), &pp);
    return bvm_grpc_frame_encode(0u, pb, pp, out_resp_frame, resp_cap, out_resp_len);
  }

  const char* tid = (tenant_id && tenant_id[0] != '\0') ? tenant_id : "default";
  bvm_stream_vault_t* sv = bvm_stream_vault_create(master_key, tid);
  std::string red(body.size() + 256u, '\0');
  size_t r1 = 0u, r2 = 0u;
  if (sv) {
    bvm_stream_vault_redact_chunk(sv, body.data(), body.size(), red.data(), red.size(), &r1);
    bvm_stream_vault_redact_flush(sv, red.data() + r1, red.size() - r1, &r2);
    red.resize(r1 + r2);
    bvm_stream_vault_destroy(sv);
  } else {
    red = body;
  }
  if (red != body) {
    out_dec->action = BVM_EXTPROC_MUTATE;
    out_dec->grpc_status = BVM_GRPC_OK;
    out_dec->http_status = 200u;
    out_dec->mutated_len = red.size() < sizeof(out_dec->mutated_body) - 1u ? red.size() : sizeof(out_dec->mutated_body) - 1u;
    std::memcpy(out_dec->mutated_body, red.data(), out_dec->mutated_len);
    std::snprintf(out_dec->reason, sizeof(out_dec->reason), "pii_redacted_mutation");
    uint8_t pb[4200]{};
    size_t pp = 0u;
    bvm_pb_encode_bytes(2u, reinterpret_cast<const uint8_t*>(out_dec->mutated_body), out_dec->mutated_len, pb, sizeof(pb), &pp);
    return bvm_grpc_frame_encode(0u, pb, pp, out_resp_frame, resp_cap, out_resp_len);
  }
  out_dec->action = BVM_EXTPROC_CONTINUE;
  out_dec->grpc_status = BVM_GRPC_OK;
  out_dec->http_status = 200u;
  std::snprintf(out_dec->reason, sizeof(out_dec->reason), "clean_continue");
  const uint8_t ok_pb[] = {0x08, 0x00};
  return bvm_grpc_frame_encode(0u, ok_pb, sizeof(ok_pb), out_resp_frame, resp_cap, out_resp_len);
}

}  // extern "C"
