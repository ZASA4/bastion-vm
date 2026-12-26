#include "bvm_ws_h2.h"

#include <cstring>
#include <unordered_map>

struct bvm_h2_guard {
  uint32_t max_rst = 10;
  uint64_t window_ms = 1000;
  uint64_t win_start_ms = 0;
  uint32_t rst_count = 0;
  uint32_t last_stream_id = 0;
  std::unordered_map<uint32_t, uint8_t> stream_state;  // 1=open, 2=closed
};

extern "C" {

BVM_API int32_t bvm_h2_parse_frame(const uint8_t* raw, size_t raw_len, bvm_h2_frame_t* out) {
  if (!raw || !out || raw_len < 9u) return BVM_ERR_INVALID_ARG;
  out->length = (uint32_t(raw[0]) << 16) | (uint32_t(raw[1]) << 8) | raw[2];
  out->type = raw[3];
  out->flags = raw[4];
  out->stream_id = ((uint32_t(raw[5]) & 0x7fu) << 24) | (uint32_t(raw[6]) << 16) |
                   (uint32_t(raw[7]) << 8) | raw[8];
  if (out->length > 16384u * 64u) return BVM_ERR_BUFFER_TOO_SMALL;
  if (raw_len < 9u + out->length) return BVM_ERR_INVALID_ARG;
  return BVM_OK;
}

BVM_API int32_t bvm_h2_encode_goaway(uint32_t last_stream_id, uint32_t err_code,
                                     uint8_t* out, size_t out_cap, size_t* out_len) {
  if (!out || !out_len) return BVM_ERR_INVALID_ARG;
  if (out_cap < 17u) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memset(out, 0, 17u);
  out[2] = 8u;  // payload length = 8
  out[3] = BVM_H2_FRAME_GOAWAY;
  out[9]  = static_cast<uint8_t>((last_stream_id >> 24) & 0x7fu);
  out[10] = static_cast<uint8_t>((last_stream_id >> 16) & 0xffu);
  out[11] = static_cast<uint8_t>((last_stream_id >> 8) & 0xffu);
  out[12] = static_cast<uint8_t>(last_stream_id & 0xffu);
  out[13] = static_cast<uint8_t>((err_code >> 24) & 0xffu);
  out[14] = static_cast<uint8_t>((err_code >> 16) & 0xffu);
  out[15] = static_cast<uint8_t>((err_code >> 8) & 0xffu);
  out[16] = static_cast<uint8_t>(err_code & 0xffu);
  *out_len = 17u;
  return BVM_OK;
}

BVM_API bvm_h2_guard_t* bvm_h2_guard_create(uint32_t max_rst_per_window, uint64_t window_ms) {
  auto* g = new bvm_h2_guard();
  g->max_rst = max_rst_per_window > 0 ? max_rst_per_window : 20u;
  g->window_ms = window_ms > 0 ? window_ms : 1000u;
  return g;
}

BVM_API void bvm_h2_guard_destroy(bvm_h2_guard_t* g) { delete g; }

BVM_API int32_t bvm_h2_guard_ingest(bvm_h2_guard_t* g, const bvm_h2_frame_t* f,
                                    uint64_t now_ms, int* out_send_goaway,
                                    uint32_t* out_err_code) {
  if (!g || !f || !out_send_goaway || !out_err_code) return BVM_ERR_INVALID_ARG;
  *out_send_goaway = 0; *out_err_code = 0;
  if (g->win_start_ms == 0 || now_ms >= g->win_start_ms + g->window_ms) {
    g->win_start_ms = now_ms;
    g->rst_count = 0;
  }
  if (f->stream_id > g->last_stream_id) g->last_stream_id = f->stream_id;
  if (f->type == BVM_H2_FRAME_HEADERS && f->stream_id > 0) {
    g->stream_state[f->stream_id] = 1u;
  } else if (f->type == BVM_H2_FRAME_RST_STREAM) {
    g->stream_state[f->stream_id] = 2u;
    if (++g->rst_count > g->max_rst) {
      *out_send_goaway = 1;
      *out_err_code = BVM_H2_ERR_ENHANCE_CALM;
      return BVM_ERR_BUDGET_EXCEEDED;
    }
  }
  if (g->stream_state.size() > 1024u) g->stream_state.clear();
  return BVM_OK;
}

}  // extern "C"
