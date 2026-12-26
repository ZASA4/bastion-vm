#include "bvm_ws_h2.h"
#include "bvm_canary.h"
#include "bvm_crypto.h"
#include "bvm_injection.h"
#include "bvm_stream_vault.h"

#include <cstring>
#include <string>

namespace {

inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

// FIPS 180-4 SHA-1 strictly for RFC 6455 Sec-WebSocket-Accept derivation.
void sha1_compute(const uint8_t* data, size_t len, uint8_t out[20]) {
  uint32_t h[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};
  std::string msg(reinterpret_cast<const char*>(data), len);
  msg.push_back(static_cast<char>(0x80u));
  while ((msg.size() % 64u) != 56u) msg.push_back('\0');
  const uint64_t bits = static_cast<uint64_t>(len) * 8ULL;
  for (int i = 7; i >= 0; --i) msg.push_back(static_cast<char>((bits >> (i * 8)) & 0xffu));
  for (size_t off = 0; off < msg.size(); off += 64u) {
    uint32_t w[80]{};
    const unsigned char* blk = reinterpret_cast<const unsigned char*>(msg.data() + off);
    for (int i = 0; i < 16; ++i) {
      w[i] = (uint32_t(blk[i * 4]) << 24) | (uint32_t(blk[i * 4 + 1]) << 16) |
             (uint32_t(blk[i * 4 + 2]) << 8) | blk[i * 4 + 3];
    }
    for (int i = 16; i < 80; ++i) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; ++i) {
      uint32_t f = 0, k = 0;
      if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999u; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1u; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdcu; }
      else { f = b ^ c ^ d; k = 0xca62c1d6u; }
      const uint32_t tmp = rotl32(a, 5) + f + e + k + w[i];
      e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
  }
  for (int i = 0; i < 5; ++i) {
    out[i * 4 + 0] = static_cast<uint8_t>(h[i] >> 24);
    out[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
    out[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
    out[i * 4 + 3] = static_cast<uint8_t>(h[i]);
  }
}

std::string b64_std(const uint8_t* d, size_t n) {
  static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  for (size_t i = 0; i < n; i += 3) {
    const uint32_t v = (uint32_t(d[i]) << 16) |
                       (i + 1 < n ? uint32_t(d[i + 1]) << 8 : 0u) |
                       (i + 2 < n ? uint32_t(d[i + 2]) : 0u);
    out.push_back(tbl[(v >> 18) & 63]); out.push_back(tbl[(v >> 12) & 63]);
    out.push_back(i + 1 < n ? tbl[(v >> 6) & 63] : '=');
    out.push_back(i + 2 < n ? tbl[v & 63] : '=');
  }
  return out;
}

}  // namespace

struct bvm_ws_guard {
  bvm_stream_vault_t* vault = nullptr;
  bvm_canary_engine_t* canary = nullptr;
  std::string frag_buf;
  std::string canary_tail;
  ~bvm_ws_guard() {
    if (vault) bvm_stream_vault_destroy(vault);
    if (canary) bvm_canary_destroy(canary);
  }
};

extern "C" {

BVM_API int32_t bvm_ws_accept_key(const char* client_key, size_t key_len,
                                  char* out_b64, size_t out_cap, size_t* out_len) {
  if (!client_key || key_len == 0 || !out_len) return BVM_ERR_INVALID_ARG;
  static const char kGuid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  std::string combined(client_key, key_len);
  combined.append(kGuid, sizeof(kGuid) - 1u);
  uint8_t digest[20]{};
  sha1_compute(reinterpret_cast<const uint8_t*>(combined.data()), combined.size(), digest);
  const std::string acc = b64_std(digest, 20);
  *out_len = acc.size();
  if (out_cap < acc.size() + 1u) return BVM_ERR_BUFFER_TOO_SMALL;
  if (out_b64) { std::memcpy(out_b64, acc.data(), acc.size()); out_b64[acc.size()] = '\0'; }
  return BVM_OK;
}

BVM_API int32_t bvm_ws_decode_frame(const uint8_t* raw, size_t raw_len,
                                    bvm_ws_frame_t* out_hdr,
                                    uint8_t* out_payload, size_t out_cap) {
  if (!raw || !out_hdr || raw_len < 2u) return BVM_ERR_INVALID_ARG;
  std::memset(out_hdr, 0, sizeof(*out_hdr));
  out_hdr->fin = (raw[0] >> 7) & 1u;
  out_hdr->opcode = raw[0] & 0x0fu;
  out_hdr->masked = (raw[1] >> 7) & 1u;
  size_t plen = raw[1] & 0x7fu;
  size_t pos = 2u;
  if (plen == 126u) {
    if (raw_len < 4u) return BVM_ERR_INVALID_ARG;
    plen = (size_t(raw[2]) << 8) | raw[3];
    pos = 4u;
  } else if (plen == 127u) {
    if (raw_len < 10u) return BVM_ERR_INVALID_ARG;
    uint64_t l64 = 0;
    for (int i = 0; i < 8; ++i) l64 = (l64 << 8) | raw[2 + i];
    if (l64 > 1048576u) return BVM_ERR_BUFFER_TOO_SMALL;
    plen = static_cast<size_t>(l64);
    pos = 10u;
  }
  if (out_hdr->masked) {
    if (raw_len < pos + 4u) return BVM_ERR_INVALID_ARG;
    std::memcpy(out_hdr->mask_key, raw + pos, 4);
    pos += 4u;
  }
  if (raw_len < pos + plen) return BVM_ERR_INVALID_ARG;
  if (plen > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  out_hdr->payload_len = plen;
  out_hdr->consumed = pos + plen;
  if (plen > 0 && out_payload) {
    for (size_t i = 0; i < plen; ++i) {
      out_payload[i] = out_hdr->masked ? static_cast<uint8_t>(raw[pos + i] ^ out_hdr->mask_key[i & 3u])
                                       : raw[pos + i];
    }
  }
  return BVM_OK;
}

BVM_API int32_t bvm_ws_build_close(uint16_t code, const char* reason,
                                   uint8_t* out, size_t out_cap, size_t* out_len) {
  if (!out || !out_len) return BVM_ERR_INVALID_ARG;
  const size_t rlen = reason ? std::strlen(reason) : 0u;
  const size_t plen = 2u + (rlen < 120u ? rlen : 120u);
  if (out_cap < 2u + plen) return BVM_ERR_BUFFER_TOO_SMALL;
  out[0] = 0x80u | BVM_WS_OP_CLOSE;
  out[1] = static_cast<uint8_t>(plen);
  out[2] = static_cast<uint8_t>(code >> 8);
  out[3] = static_cast<uint8_t>(code & 0xffu);
  if (plen > 2u) std::memcpy(out + 4, reason, plen - 2u);
  *out_len = 2u + plen;
  return BVM_OK;
}

BVM_API bvm_ws_guard_t* bvm_ws_guard_create(const uint8_t master_key[32], const char* tenant_id) {
  if (!master_key || !tenant_id) return nullptr;
  auto* g = new bvm_ws_guard();
  g->vault = bvm_stream_vault_create(master_key, tenant_id);
  g->canary = bvm_canary_create(master_key, tenant_id);
  return g;
}

BVM_API void bvm_ws_guard_destroy(bvm_ws_guard_t* g) { delete g; }

BVM_API int32_t bvm_ws_guard_ingest_client(bvm_ws_guard_t* g, const uint8_t* raw, size_t raw_len,
    char* out_redacted, size_t out_cap, size_t* out_len, uint16_t* out_close_code) {
  if (!g || !raw || !out_len || !out_close_code) return BVM_ERR_INVALID_ARG;
  *out_close_code = 0; *out_len = 0;
  std::string payload(raw_len, '\0');
  bvm_ws_frame_t hdr{};
  const int32_t rc = bvm_ws_decode_frame(raw, raw_len, &hdr,
                                         reinterpret_cast<uint8_t*>(payload.data()), payload.size());
  if (rc != BVM_OK) return rc;
  payload.resize(hdr.payload_len);
  if (hdr.opcode == BVM_WS_OP_TEXT || hdr.opcode == BVM_WS_OP_CONT) {
    g->frag_buf += payload;
    if (g->frag_buf.size() > 262144u) { *out_close_code = BVM_WS_CLOSE_POLICY; return BVM_ERR_INJECTION; }
    if (!hdr.fin) return BVM_OK;
    const std::string msg = std::move(g->frag_buf);
    g->frag_buf.clear();
    bvm_inj_result_t ir{};
    bvm_injection_scan(msg.data(), msg.size(), &ir);
    if (ir.action == BVM_INJ_BLOCK) { *out_close_code = BVM_WS_CLOSE_POLICY; return BVM_ERR_INJECTION; }
    std::string red(msg.size() + 1024u, '\0'); size_t r1 = 0, r2 = 0;
    bvm_stream_vault_redact_chunk(g->vault, msg.data(), msg.size(), red.data(), red.size(), &r1);
    bvm_stream_vault_redact_flush(g->vault, red.data() + r1, red.size() - r1, &r2);
    red.resize(r1 + r2);
    *out_len = red.size();
    if (red.size() > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
    if (!red.empty() && out_redacted) std::memcpy(out_redacted, red.data(), red.size());
  }
  return BVM_OK;
}

BVM_API int32_t bvm_ws_guard_ingest_server(bvm_ws_guard_t* g, const uint8_t* raw, size_t raw_len,
    char* out_restored, size_t out_cap, size_t* out_len, uint16_t* out_close_code) {
  if (!g || !raw || !out_len || !out_close_code) return BVM_ERR_INVALID_ARG;
  *out_close_code = 0; *out_len = 0;
  std::string payload(raw_len, '\0');
  bvm_ws_frame_t hdr{};
  const int32_t rc = bvm_ws_decode_frame(raw, raw_len, &hdr,
                                         reinterpret_cast<uint8_t*>(payload.data()), payload.size());
  if (rc != BVM_OK) return rc;
  payload.resize(hdr.payload_len);
  const std::string win = g->canary_tail + payload;
  if (bvm_canary_scan_outbound(g->canary, win.data(), win.size()) == BVM_ERR_KILL_EXFIL) {
    *out_close_code = BVM_WS_CLOSE_POLICY;
    return BVM_ERR_KILL_EXFIL;
  }
  g->canary_tail = win.size() > 64u ? win.substr(win.size() - 64u) : win;
  std::string out(payload.size() + 1024u, '\0'); size_t l1 = 0, l2 = 0;
  bvm_stream_vault_restore_chunk(g->vault, payload.data(), payload.size(), out.data(), out.size(), &l1);
  if (hdr.fin) bvm_stream_vault_restore_flush(g->vault, out.data() + l1, out.size() - l1, &l2);
  out.resize(l1 + l2);
  *out_len = out.size();
  if (out.size() > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  if (!out.empty() && out_restored) std::memcpy(out_restored, out.data(), out.size());
  return BVM_OK;
}

}  // extern "C"
