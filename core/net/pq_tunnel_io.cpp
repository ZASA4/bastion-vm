#include "bvm_tunnel.h"

#include <cstring>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace {

inline uint32_t get_le32_io(const uint8_t* p) {
  uint32_t v = 0;
  std::memcpy(&v, p, 4);
  return v;
}

bool send_all_io(int fd, const uint8_t* buf, size_t len) {
  size_t sent = 0;
  while (sent < len) {
    const ssize_t n = ::send(fd, buf + sent, len - sent, 0);
    if (n <= 0) return false;
    sent += static_cast<size_t>(n);
  }
  return true;
}

bool recv_all_io(int fd, uint8_t* buf, size_t len) {
  size_t got = 0;
  while (got < len) {
    const ssize_t n = ::recv(fd, buf + got, len - got, 0);
    if (n <= 0) return false;
    got += static_cast<size_t>(n);
  }
  return true;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_tunnel_handshake_client(bvm_tunnel_ctx_t* ctx, int fd,
                                            const uint8_t srv_xpk[32],
                                            const uint8_t srv_pq_pk[BVM_MLKEM768_PK_BYTES]) {
  uint8_t hello[BVM_TUNNEL_CLIENT_HELLO_BYTES]{}, exp_ack[32]{}, ack[32]{};
  int32_t rc = bvm_tunnel_client_hello(ctx, srv_xpk, srv_pq_pk, hello, exp_ack);
  if (rc != BVM_OK) return rc;
  if (!send_all_io(fd, hello, sizeof(hello)) || !recv_all_io(fd, ack, sizeof(ack))) return BVM_ERR_INTERNAL;
  return bvm_tunnel_client_finish(ctx, ack, exp_ack);
}

BVM_API int32_t bvm_tunnel_handshake_server(bvm_tunnel_ctx_t* ctx, int fd,
                                            const uint8_t expected_cli_xpk[32],
                                            const uint8_t srv_pq_sk[BVM_MLKEM768_SK_BYTES]) {
  uint8_t hello[BVM_TUNNEL_CLIENT_HELLO_BYTES]{}, ack[32]{};
  if (!recv_all_io(fd, hello, sizeof(hello))) return BVM_ERR_INTERNAL;
  int32_t rc = bvm_tunnel_server_accept(ctx, expected_cli_xpk, srv_pq_sk, hello, ack);
  if (rc != BVM_OK) return rc;
  return send_all_io(fd, ack, sizeof(ack)) ? BVM_OK : BVM_ERR_INTERNAL;
}

BVM_API int32_t bvm_tunnel_send_frame(bvm_tunnel_ctx_t* ctx, int fd,
                                      const uint8_t* pt, size_t pt_len) {
  std::vector<uint8_t> frame(BVM_TUNNEL_FRAME_HDR_BYTES + pt_len + BVM_TUNNEL_TAG_BYTES);
  size_t flen = 0;
  int32_t rc = bvm_tunnel_seal(ctx, pt, pt_len, frame.data(), frame.size(), &flen);
  if (rc != BVM_OK) return rc;
  return send_all_io(fd, frame.data(), flen) ? BVM_OK : BVM_ERR_INTERNAL;
}

BVM_API int32_t bvm_tunnel_recv_frame(bvm_tunnel_ctx_t* ctx, int fd,
                                      uint8_t* pt_out, size_t pt_cap, size_t* out_len) {
  uint8_t hdr[BVM_TUNNEL_FRAME_HDR_BYTES]{};
  if (!recv_all_io(fd, hdr, sizeof(hdr))) return BVM_ERR_INTERNAL;
  const uint32_t pt_len = get_le32_io(hdr + 8);
  if (pt_len > BVM_TUNNEL_MAX_PAYLOAD) return BVM_ERR_TAMPERED;
  std::vector<uint8_t> frame(BVM_TUNNEL_FRAME_HDR_BYTES + static_cast<size_t>(pt_len) + BVM_TUNNEL_TAG_BYTES);
  std::memcpy(frame.data(), hdr, sizeof(hdr));
  if (!recv_all_io(fd, frame.data() + sizeof(hdr), static_cast<size_t>(pt_len) + BVM_TUNNEL_TAG_BYTES)) {
    return BVM_ERR_INTERNAL;
  }
  return bvm_tunnel_open(ctx, frame.data(), frame.size(), pt_out, pt_cap, out_len);
}

}  // extern "C"
