#include "bvm_grpc.h"

#include <cstring>

namespace {

bool read_varint(const uint8_t* buf, size_t len, size_t& pos, uint64_t& out) {
  uint64_t val = 0;
  for (unsigned shift = 0; shift < 64u; shift += 7u) {
    if (pos >= len) return false;
    const uint8_t b = buf[pos++];
    if (shift == 63u && b > 1u) return false;  // 64-bit varint overflow guard
    val |= static_cast<uint64_t>(b & 0x7fu) << shift;
    if ((b & 0x80u) == 0u) { out = val; return true; }
  }
  return false;
}

void write_varint(uint8_t* out, size_t cap, size_t& pos, uint64_t v, bool& ok) {
  do {
    if (pos >= cap) { ok = false; return; }
    uint8_t b = static_cast<uint8_t>(v & 0x7fu);
    v >>= 7;
    if (v != 0u) b |= 0x80u;
    out[pos++] = b;
  } while (v != 0u);
}

struct StaticEntry { const char* name; const char* value; };
const StaticEntry kHpackStatic[] = {
  {"", ""},
  {":authority", ""}, {":method", "GET"}, {":method", "POST"}, {":path", "/"},
  {":path", "/index.html"}, {":scheme", "http"}, {":scheme", "https"},
  {":status", "200"}, {":status", "204"}, {":status", "206"}, {":status", "304"},
  {":status", "400"}, {":status", "404"}, {":status", "500"},
  {"accept-charset", ""}, {"accept-encoding", "gzip, deflate"}, {"accept-language", ""},
  {"accept-ranges", ""}, {"accept", ""}, {"access-control-allow-origin", ""},
  {"age", ""}, {"allow", ""}, {"authorization", ""}, {"cache-control", ""},
  {"content-disposition", ""}, {"content-encoding", ""}, {"content-language", ""},
  {"content-length", ""}, {"content-location", ""}, {"content-range", ""},
  {"content-type", ""}, {"cookie", ""}, {"date", ""}, {"etag", ""},
  {"expect", ""}, {"expires", ""}, {"from", ""}, {"host", ""}, {"if-match", ""},
  {"if-modified-since", ""}, {"if-none-match", ""}, {"if-range", ""},
  {"if-unmodified-since", ""}, {"last-modified", ""}, {"link", ""}, {"location", ""},
  {"max-forwards", ""}, {"proxy-authenticate", ""}, {"proxy-authorization", ""},
  {"range", ""}, {"referer", ""}, {"refresh", ""}, {"retry-after", ""},
  {"server", ""}, {"set-cookie", ""}, {"strict-transport-security", ""},
  {"transfer-encoding", ""}, {"user-agent", ""}, {"vary", ""}, {"via", ""},
  {"www-authenticate", ""}
};
constexpr size_t kHpackStaticCount = sizeof(kHpackStatic) / sizeof(kHpackStatic[0]);

bool read_hpack_int(const uint8_t* buf, size_t len, size_t& pos, unsigned prefix_bits, uint64_t& out) {
  if (pos >= len) return false;
  const uint64_t mask = (1ULL << prefix_bits) - 1ULL;
  uint64_t val = buf[pos++] & mask;
  if (val < mask) { out = val; return true; }
  uint64_t m = 0;
  for (;;) {
    if (pos >= len || m >= 63u) return false;
    const uint8_t b = buf[pos++];
    const uint64_t add = static_cast<uint64_t>(b & 0x7fu) << m;
    if (val > UINT64_MAX - add) return false;
    val += add;
    m += 7u;
    if ((b & 0x80u) == 0u) break;
  }
  out = val;
  return true;
}

bool read_hpack_str(const uint8_t* buf, size_t len, size_t& pos, char* dst, size_t cap) {
  if (pos >= len) return false;
  if ((buf[pos] & 0x80u) != 0u) return false;  // reject Huffman flag in raw literal path
  uint64_t slen = 0;
  if (!read_hpack_int(buf, len, pos, 7u, slen)) return false;
  if (slen > len - pos || slen >= cap) return false;
  if (slen > 0u) std::memcpy(dst, buf + pos, static_cast<size_t>(slen));
  dst[slen] = '\0';
  pos += static_cast<size_t>(slen);
  return true;
}

void copy_z(char* dst, size_t cap, const char* src) {
  if (cap == 0u) return;
  const size_t n = std::strlen(src);
  const size_t c = n < cap - 1u ? n : cap - 1u;
  if (c > 0u) std::memcpy(dst, src, c);
  dst[c] = '\0';
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_pb_decode_next(const uint8_t* buf, size_t len, size_t* io_pos,
                                   uint32_t depth, bvm_pb_field_t* out) {
  if (!io_pos || !out || (len > 0u && !buf)) return BVM_ERR_INVALID_ARG;
  if (depth > BVM_PB_MAX_DEPTH) return BVM_ERR_SCHEMA;
  if (*io_pos >= len) return BVM_ERR_NOT_FOUND;
  std::memset(out, 0, sizeof(*out));
  size_t pos = *io_pos;
  uint64_t tag = 0;
  if (!read_varint(buf, len, pos, tag)) return BVM_ERR_SCHEMA;
  const uint32_t fnum = static_cast<uint32_t>(tag >> 3);
  const uint8_t wtype = static_cast<uint8_t>(tag & 0x07u);
  if (fnum == 0u) return BVM_ERR_SCHEMA;
  out->field_number = fnum;
  out->wire_type = wtype;
  switch (wtype) {
    case BVM_PB_WIRE_VARINT:
      if (!read_varint(buf, len, pos, out->varint_val)) return BVM_ERR_SCHEMA;
      break;
    case BVM_PB_WIRE_I64:
      if (len - pos < 8u) return BVM_ERR_SCHEMA;
      std::memcpy(&out->varint_val, buf + pos, 8u);
      pos += 8u;
      break;
    case BVM_PB_WIRE_I32: {
      if (len - pos < 4u) return BVM_ERR_SCHEMA;
      uint32_t v32 = 0;
      std::memcpy(&v32, buf + pos, 4u);
      out->varint_val = v32;
      pos += 4u;
      break;
    }
    case BVM_PB_WIRE_LEN: {
      uint64_t blen = 0;
      if (!read_varint(buf, len, pos, blen) || blen > len - pos) return BVM_ERR_SCHEMA;
      out->bytes_ptr = buf + pos;
      out->bytes_len = static_cast<size_t>(blen);
      pos += static_cast<size_t>(blen);
      break;
    }
    default:
      return BVM_ERR_SCHEMA;
  }
  *io_pos = pos;
  return BVM_OK;
}

BVM_API int32_t bvm_pb_encode_bytes(uint32_t field_number, const uint8_t* val, size_t val_len,
                                    uint8_t* out, size_t out_cap, size_t* io_pos) {
  if (!out || !io_pos || field_number == 0u || (val_len > 0u && !val)) return BVM_ERR_INVALID_ARG;
  size_t pos = *io_pos;
  bool ok = true;
  write_varint(out, out_cap, pos, (static_cast<uint64_t>(field_number) << 3) | BVM_PB_WIRE_LEN, ok);
  write_varint(out, out_cap, pos, val_len, ok);
  if (!ok || val_len > out_cap - pos) return BVM_ERR_BUFFER_TOO_SMALL;
  if (val_len > 0u) std::memcpy(out + pos, val, val_len);
  pos += val_len;
  *io_pos = pos;
  return BVM_OK;
}

BVM_API int32_t bvm_hpack_decode(const uint8_t* buf, size_t len,
                                 bvm_hpack_hdr_t* out_hdrs, size_t max_hdrs, size_t* out_count) {
  if (!out_count || (len > 0u && !buf) || (max_hdrs > 0u && !out_hdrs)) return BVM_ERR_INVALID_ARG;
  *out_count = 0u;
  size_t pos = 0u, cnt = 0u;
  while (pos < len) {
    if (cnt >= max_hdrs) return BVM_ERR_BUFFER_TOO_SMALL;
    const uint8_t b = buf[pos];
    bvm_hpack_hdr_t& h = out_hdrs[cnt];
    std::memset(&h, 0, sizeof(h));
    if ((b & 0x80u) != 0u) {
      uint64_t idx = 0;
      if (!read_hpack_int(buf, len, pos, 7u, idx) || idx == 0u || idx >= kHpackStaticCount) return BVM_ERR_SCHEMA;
      copy_z(h.name, sizeof(h.name), kHpackStatic[idx].name);
      copy_z(h.value, sizeof(h.value), kHpackStatic[idx].value);
    } else if ((b & 0xc0u) == 0x40u || (b & 0xf0u) == 0x00u || (b & 0xf0u) == 0x10u) {
      const unsigned pbits = (b & 0xc0u) == 0x40u ? 6u : 4u;
      uint64_t idx = 0;
      if (!read_hpack_int(buf, len, pos, pbits, idx)) return BVM_ERR_SCHEMA;
      if (idx > 0u) {
        if (idx >= kHpackStaticCount) return BVM_ERR_SCHEMA;
        copy_z(h.name, sizeof(h.name), kHpackStatic[idx].name);
      } else {
        if (!read_hpack_str(buf, len, pos, h.name, sizeof(h.name))) return BVM_ERR_SCHEMA;
      }
      if (!read_hpack_str(buf, len, pos, h.value, sizeof(h.value))) return BVM_ERR_SCHEMA;
    } else {
      return BVM_ERR_SCHEMA;
    }
    ++cnt;
  }
  *out_count = cnt;
  return BVM_OK;
}

}  // extern "C"
