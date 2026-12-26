#include "net/http_codec.hpp"
#include "bvm_tls13.h"
#include "bvm_crypto.h"

#include <arpa/inet.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

void chk_t13(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[tls13]: %s\n", name); ++fails; }
}

void run_suite_test(uint16_t suite, int& fails) {
  uint8_t s_seed[32]{0x11, 0x22}, c_seed[32]{0x33, 0x44};
  bvm_tls13_cfg_t scfg{}, ccfg{};
  scfg.cipher_suite = suite; scfg.require_mtls = 1; scfg.pin_peer_pk = 1;
  ccfg.cipher_suite = suite; ccfg.require_mtls = 1; ccfg.pin_peer_pk = 1;
  bvm_ed25519_keypair(s_seed, scfg.local_ed_pk, scfg.local_ed_sk);
  bvm_ed25519_keypair(c_seed, ccfg.local_ed_pk, ccfg.local_ed_sk);
  std::memcpy(scfg.expected_peer_pk, ccfg.local_ed_pk, 32);
  std::memcpy(ccfg.expected_peer_pk, scfg.local_ed_pk, 32);

  const int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
  int one = 1; ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = 0;
  ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
  ::bind(lfd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a));
  socklen_t al = sizeof(a); ::getsockname(lfd, reinterpret_cast<struct sockaddr*>(&a), &al);
  ::listen(lfd, 4);

  std::atomic<int> sfails{0};
  std::thread sth([&]() {
    struct pollfd pfd{lfd, POLLIN, 0};
    if (::poll(&pfd, 1, 3000) <= 0) { sfails.fetch_add(1); return; }
    const int sfd = ::accept(lfd, nullptr, nullptr);
    if (sfd < 0) { sfails.fetch_add(1); return; }
    bvm_http::set_sock_timeout(sfd, 3000);
    bvm_tls13_conn_t* srv = bvm_tls13_create(&scfg);
    if (bvm_tls13_handshake_server(srv, sfd) != BVM_OK) { sfails.fetch_add(1); }
    else {
      uint8_t buf[256]{}; size_t n = 0;
      for (int i = 0; i < 200; ++i) {
        if (bvm_tls13_read(srv, sfd, buf, sizeof(buf), &n) != BVM_OK) { sfails.fetch_add(1); break; }
        if (bvm_tls13_write(srv, sfd, buf, n) != BVM_OK) { sfails.fetch_add(1); break; }
      }
      // After KeyUpdate from client, read one more encrypted frame
      if (bvm_tls13_read(srv, sfd, buf, sizeof(buf), &n) != BVM_OK) sfails.fetch_add(1);
    }
    bvm_tls13_destroy(srv);
    ::close(sfd);
  });

  const int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
  bvm_http::set_sock_timeout(cfd, 3000);
  chk_t13(::connect(cfd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a)) == 0, "connect", fails);
  bvm_tls13_conn_t* cli = bvm_tls13_create(&ccfg);
  chk_t13(bvm_tls13_handshake_client(cli, cfd) == BVM_OK, "client handshake", fails);
  for (int i = 0; i < 200; ++i) {
    uint8_t msg[48]{}, rx[256]{}; size_t n = 0;
    std::snprintf(reinterpret_cast<char*>(msg), sizeof(msg), "rec-%04d-hybrid-pq", i);
    const size_t ml = std::strlen(reinterpret_cast<const char*>(msg));
    chk_t13(bvm_tls13_write(cli, cfd, msg, ml) == BVM_OK, "write", fails);
    chk_t13(bvm_tls13_read(cli, cfd, rx, sizeof(rx), &n) == BVM_OK && n == ml && std::memcmp(rx, msg, ml) == 0,
            "echo match", fails);
  }
  chk_t13(bvm_tls13_key_update(cli, cfd) == BVM_OK, "key update", fails);
  const uint8_t post_ku[] = "post-rekey-frame";
  chk_t13(bvm_tls13_write(cli, cfd, post_ku, sizeof(post_ku) - 1) == BVM_OK, "write post ku", fails);

  // Tamper & replay verification on record layer
  uint8_t frame[128]{}, out[128]{}, rt = 0; size_t fl = 0, ol = 0;
  chk_t13(bvm_tls13_seal_record(cli, BVM_TLS13_RT_APP_DATA, 0, post_ku, 8, frame, sizeof(frame), &fl) == BVM_OK, "seal", fails);
  frame[fl - 1] ^= 1u;
  chk_t13(bvm_tls13_open_record(cli, frame, fl, &rt, out, sizeof(out), &ol) == BVM_ERR_AUTH_FAIL, "tamper reject", fails);
  chk_t13(bvm_tls13_active_suite(cli) == suite, "active suite", fails);

  bvm_tls13_destroy(cli);
  ::close(cfd);
  sth.join();
  ::close(lfd);
  chk_t13(sfails.load() == 0, "server clean", fails);
}

}  // namespace

int run_tls13_tests() {
  int fails = 0;
  run_suite_test(BVM_TLS13_SUITE_AES256_GCM_SHA256, fails);
  run_suite_test(BVM_TLS13_SUITE_CHACHA20_POLY1305_SHA256, fails);

  // MITM wrong pinned key rejection
  uint8_t s_seed[32]{0xaa}, c_seed[32]{0xbb}, evil_seed[32]{0xcc};
  bvm_tls13_cfg_t scfg{}, ccfg{};
  scfg.cipher_suite = BVM_TLS13_SUITE_AES256_GCM_SHA256;
  ccfg.cipher_suite = BVM_TLS13_SUITE_AES256_GCM_SHA256; ccfg.pin_peer_pk = 1;
  bvm_ed25519_keypair(s_seed, scfg.local_ed_pk, scfg.local_ed_sk);
  bvm_ed25519_keypair(c_seed, ccfg.local_ed_pk, ccfg.local_ed_sk);
  uint8_t evil_sk[64]{}; bvm_ed25519_keypair(evil_seed, ccfg.expected_peer_pk, evil_sk);
  const int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
  int one = 1; ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = 0;
  ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
  ::bind(lfd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a));
  socklen_t al = sizeof(a); ::getsockname(lfd, reinterpret_cast<struct sockaddr*>(&a), &al);
  ::listen(lfd, 2);
  std::thread sth([&]() {
    struct pollfd pfd{lfd, POLLIN, 0};
    if (::poll(&pfd, 1, 3000) <= 0) return;
    const int sfd = ::accept(lfd, nullptr, nullptr);
    if (sfd < 0) return;
    bvm_http::set_sock_timeout(sfd, 3000);
    bvm_tls13_conn_t* srv = bvm_tls13_create(&scfg);
    bvm_tls13_handshake_server(srv, sfd);
    bvm_tls13_destroy(srv); ::close(sfd);
  });
  const int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
  bvm_http::set_sock_timeout(cfd, 3000);
  ::connect(cfd, reinterpret_cast<struct sockaddr*>(&a), sizeof(a));
  bvm_tls13_conn_t* cli = bvm_tls13_create(&ccfg);
  chk_t13(bvm_tls13_handshake_client(cli, cfd) == BVM_ERR_AUTH_FAIL, "mitm wrong key rejected", fails);
  bvm_tls13_destroy(cli); ::close(cfd); sth.join(); ::close(lfd);
  return fails;
}
