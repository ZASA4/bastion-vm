#ifndef BVM_TLS13_H
#define BVM_TLS13_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_TLS13_SUITE_AES256_GCM_SHA256       0x1302u
#define BVM_TLS13_SUITE_CHACHA20_POLY1305_SHA256 0x1303u
#define BVM_TLS13_VERSION_13                    0x0304u

#define BVM_TLS13_RT_HANDSHAKE                  22u
#define BVM_TLS13_RT_APP_DATA                   23u
#define BVM_TLS13_RT_KEY_UPDATE                 24u

#define BVM_TLS13_MAX_RECORD_PLAIN              16384u

typedef struct bvm_tls13_cfg_s {
  uint16_t cipher_suite;     /* BVM_TLS13_SUITE_* */
  int require_mtls;          /* 1 = require mutual Ed25519 client auth */
  uint8_t local_ed_sk[64];
  uint8_t local_ed_pk[32];
  uint8_t expected_peer_pk[32];
  int pin_peer_pk;           /* 1 = verify peer Ed25519 pk matches expected_peer_pk */
} bvm_tls13_cfg_t;

typedef struct bvm_tls13_conn bvm_tls13_conn_t;

BVM_API bvm_tls13_conn_t* bvm_tls13_create(const bvm_tls13_cfg_t* cfg);
BVM_API void bvm_tls13_destroy(bvm_tls13_conn_t* conn);

BVM_API int32_t bvm_tls13_handshake_client(bvm_tls13_conn_t* conn, int fd);
BVM_API int32_t bvm_tls13_handshake_server(bvm_tls13_conn_t* conn, int fd);

BVM_API int32_t bvm_tls13_write(bvm_tls13_conn_t* conn, int fd, const uint8_t* data, size_t len);
BVM_API int32_t bvm_tls13_read(bvm_tls13_conn_t* conn, int fd, uint8_t* out, size_t cap, size_t* out_len);
BVM_API int32_t bvm_tls13_key_update(bvm_tls13_conn_t* conn, int fd);

/* Direct record encode/decode exposed for tamper/replay verification tests. */
BVM_API int32_t bvm_tls13_seal_record(const bvm_tls13_conn_t* conn, uint8_t rtype,
                                      uint64_t seq, const uint8_t* pt, size_t len,
                                      uint8_t* frame_out, size_t out_cap, size_t* out_len);
BVM_API int32_t bvm_tls13_open_record(bvm_tls13_conn_t* conn, const uint8_t* frame, size_t frame_len,
                                      uint8_t* out_rtype, uint8_t* pt_out, size_t pt_cap, size_t* out_len);

BVM_API uint16_t bvm_tls13_active_suite(const bvm_tls13_conn_t* conn);
BVM_API uint64_t bvm_tls13_tx_seq(const bvm_tls13_conn_t* conn);
BVM_API uint64_t bvm_tls13_rx_seq(const bvm_tls13_conn_t* conn);

BVM_API int32_t bvm_tls13_pin_peer_key(bvm_tls13_conn_t* conn, const uint8_t peer_pk[32]);

/* Verify peer X.509 v3 DER certificate chain (+ optional CRL & SPIFFE trust domain)
 * and pin leaf Ed25519 public key into the TLS 1.3 connection config. */
BVM_API int32_t bvm_tls13_verify_peer_x509(bvm_tls13_conn_t* conn,
                                           const uint8_t* const* chain_der,
                                           const size_t* chain_lens, size_t chain_count,
                                           const uint8_t* root_ca_der, size_t root_ca_len,
                                           const uint8_t* crl_der, size_t crl_len,
                                           uint64_t now_unix_s,
                                           const char* expected_spiffe_domain,
                                           char* out_spiffe_uri, size_t uri_cap);

#ifdef __cplusplus
}
#endif

#endif /* BVM_TLS13_H */
