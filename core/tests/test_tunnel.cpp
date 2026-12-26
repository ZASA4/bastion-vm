#include "net/http_codec.hpp"
#include "bvm_tunnel.h"
#include "bvm_crypto.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

void check_tn(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[tunnel]: %s\n", name); ++fails; }
}

}  // namespace

int run_tunnel_tests() {
  int fails = 0;
  uint8_t cli_sk[32]{0x11}, srv_sk[32]{0x22}, rogue_sk[32]{0x99};
  uint8_t pq_pk[BVM_MLKEM768_PK_BYTES]{}, pq_sk[BVM_MLKEM768_SK_BYTES]{};
  check_tn(bvm_mlkem768_keygen(pq_pk, pq_sk) == BVM_OK, "pq keygen", fails);

  bvm_tunnel_ctx_t cli{}, srv{};
  check_tn(bvm_tunnel_init(&cli, BVM_TUNNEL_CLIENT, cli_sk) == BVM_OK, "cli init", fails);
  check_tn(bvm_tunnel_init(&srv, BVM_TUNNEL_SERVER, srv_sk) == BVM_OK, "srv init", fails);
  bvm_tunnel_set_rekey_interval(&cli, 25u);
  bvm_tunnel_set_rekey_interval(&srv, 25u);

  // Full loopback socketpair 1-RTT PQ Noise_IK handshake + 200 bidirectional frames
  int fds[2]{-1, -1};
  check_tn(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair", fails);
  bvm_http::set_sock_timeout(fds[0], 3000);
  bvm_http::set_sock_timeout(fds[1], 3000);
  std::atomic<int32_t> srv_rc{0};
  std::atomic<int> srv_frames{0};
  std::thread t([&]() {
    int32_t rc = bvm_tunnel_handshake_server(&srv, fds[1], cli.static_pk, pq_sk);
    srv_rc.store(rc);
    if (rc != BVM_OK) return;
    uint8_t buf[512]{};
    size_t len = 0;
    for (int i = 0; i < 100; ++i) {
      if (bvm_tunnel_recv_frame(&srv, fds[1], buf, sizeof(buf), &len) != BVM_OK) return;
      if (bvm_tunnel_send_frame(&srv, fds[1], buf, len) != BVM_OK) return;
      srv_frames.fetch_add(1);
    }
  });
  check_tn(bvm_tunnel_handshake_client(&cli, fds[0], srv.static_pk, pq_pk) == BVM_OK, "cli handshake", fails);
  uint8_t msg[64]{}, echo[64]{};
  size_t elen = 0;
  for (int i = 0; i < 100; ++i) {
    std::snprintf(reinterpret_cast<char*>(msg), sizeof(msg), "pq-frame-%03d-secret", i);
    const size_t ml = std::strlen(reinterpret_cast<const char*>(msg));
    check_tn(bvm_tunnel_send_frame(&cli, fds[0], msg, ml) == BVM_OK, "cli send", fails);
    check_tn(bvm_tunnel_recv_frame(&cli, fds[0], echo, sizeof(echo), &elen) == BVM_OK, "cli recv", fails);
    check_tn(elen == ml && std::memcmp(msg, echo, ml) == 0, "echo match", fails);
  }
  t.join();
  ::close(fds[0]);
  ::close(fds[1]);
  check_tn(srv_rc.load() == BVM_OK && srv_frames.load() == 100, "srv 100 round-trips", fails);
  check_tn(cli.tx_rekey_count >= 3u && srv.rx_rekey_count >= 3u, "auto rekey triggered", fails);

  // Replay and tamper rejection tests
  uint8_t frame[256]{}, pt[128]{};
  size_t flen = 0, plen = 0;
  check_tn(bvm_tunnel_seal(&cli, reinterpret_cast<const uint8_t*>("hello"), 5, frame, sizeof(frame), &flen) == BVM_OK,
           "seal ok", fails);
  check_tn(bvm_tunnel_open(&srv, frame, flen, pt, sizeof(pt), &plen) == BVM_OK, "open ok", fails);
  check_tn(bvm_tunnel_open(&srv, frame, flen, pt, sizeof(pt), &plen) == BVM_ERR_REPLAY_CONFLICT,
           "replay rejected", fails);
  check_tn(bvm_tunnel_seal(&cli, reinterpret_cast<const uint8_t*>("world"), 5, frame, sizeof(frame), &flen) == BVM_OK,
           "seal2 ok", fails);
  frame[flen - 1] ^= 0x01u;
  check_tn(bvm_tunnel_open(&srv, frame, flen, pt, sizeof(pt), &plen) == BVM_ERR_AUTH_FAIL,
           "tamper rejected", fails);

  // MITM / wrong peer static key rejection
  bvm_tunnel_ctx_t mitm_cli{}, mitm_srv{};
  bvm_tunnel_init(&mitm_cli, BVM_TUNNEL_CLIENT, rogue_sk);
  bvm_tunnel_init(&mitm_srv, BVM_TUNNEL_SERVER, srv_sk);
  uint8_t hello[BVM_TUNNEL_CLIENT_HELLO_BYTES]{}, exp_ack[32]{}, ack[32]{};
  check_tn(bvm_tunnel_client_hello(&mitm_cli, mitm_srv.static_pk, pq_pk, hello, exp_ack) == BVM_OK,
           "mitm hello", fails);
  check_tn(bvm_tunnel_server_accept(&mitm_srv, cli.static_pk, pq_sk, hello, ack) == BVM_ERR_AUTH_FAIL,
           "wrong peer static key rejected", fails);

  bvm_tunnel_destroy(&cli);
  bvm_tunnel_destroy(&srv);
  bvm_tunnel_destroy(&mitm_cli);
  bvm_tunnel_destroy(&mitm_srv);
  return fails;
}
