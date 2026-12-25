#ifndef BVM_TUNNEL_H
#define BVM_TUNNEL_H

#include "bvm_abi.h"
#include "bvm_pqc.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_TUNNEL_CLIENT_HELLO_BYTES (32u + BVM_MLKEM768_CT_BYTES + 32u + 16u)
#define BVM_TUNNEL_SERVER_ACK_BYTES   32u
#define BVM_TUNNEL_FRAME_HDR_BYTES    13u
#define BVM_TUNNEL_TAG_BYTES          16u
#define BVM_TUNNEL_MAX_PAYLOAD        65536u

typedef enum bvm_tunnel_role {
  BVM_TUNNEL_CLIENT = 0,
  BVM_TUNNEL_SERVER = 1
} bvm_tunnel_role_t;

typedef struct bvm_tunnel_ctx {
  uint32_t role;
  uint32_t established;
  uint8_t static_sk[32];
  uint8_t static_pk[32];
  uint8_t tx_key[32];
  uint8_t rx_key[32];
  uint8_t session_id[32];
  uint64_t tx_nonce;
  uint64_t rx_max_nonce;
  uint64_t rx_window;
  uint64_t rekey_interval;
  uint64_t tx_rekey_count;
  uint64_t rx_rekey_count;
} bvm_tunnel_ctx_t;

BVM_API int32_t bvm_tunnel_init(bvm_tunnel_ctx_t* ctx, uint32_t role,
                                const uint8_t static_sk[32]);
BVM_API void bvm_tunnel_destroy(bvm_tunnel_ctx_t* ctx);
BVM_API int32_t bvm_tunnel_set_rekey_interval(bvm_tunnel_ctx_t* ctx, uint64_t interval);

/* In-memory 1-RTT Noise_IK + ML-KEM-768 handshake primitives */
BVM_API int32_t bvm_tunnel_client_hello(bvm_tunnel_ctx_t* ctx,
                                        const uint8_t srv_xpk[32],
                                        const uint8_t srv_pq_pk[BVM_MLKEM768_PK_BYTES],
                                        uint8_t hello_out[BVM_TUNNEL_CLIENT_HELLO_BYTES],
                                        uint8_t expected_ack[BVM_TUNNEL_SERVER_ACK_BYTES]);
BVM_API int32_t bvm_tunnel_server_accept(bvm_tunnel_ctx_t* ctx,
                                         const uint8_t expected_cli_xpk[32],
                                         const uint8_t srv_pq_sk[BVM_MLKEM768_SK_BYTES],
                                         const uint8_t hello_in[BVM_TUNNEL_CLIENT_HELLO_BYTES],
                                         uint8_t ack_out[BVM_TUNNEL_SERVER_ACK_BYTES]);
BVM_API int32_t bvm_tunnel_client_finish(bvm_tunnel_ctx_t* ctx,
                                         const uint8_t ack_in[BVM_TUNNEL_SERVER_ACK_BYTES],
                                         const uint8_t expected_ack[BVM_TUNNEL_SERVER_ACK_BYTES]);

/* Framed AEAD record layer with monotonic anti-replay and automatic rekeying */
BVM_API int32_t bvm_tunnel_seal(bvm_tunnel_ctx_t* ctx,
                                const uint8_t* pt, size_t pt_len,
                                uint8_t* frame_out, size_t frame_cap, size_t* out_len);
BVM_API int32_t bvm_tunnel_open(bvm_tunnel_ctx_t* ctx,
                                const uint8_t* frame_in, size_t frame_len,
                                uint8_t* pt_out, size_t pt_cap, size_t* out_len);

/* Blocking POSIX socket helpers */
BVM_API int32_t bvm_tunnel_handshake_client(bvm_tunnel_ctx_t* ctx, int fd,
                                            const uint8_t srv_xpk[32],
                                            const uint8_t srv_pq_pk[BVM_MLKEM768_PK_BYTES]);
BVM_API int32_t bvm_tunnel_handshake_server(bvm_tunnel_ctx_t* ctx, int fd,
                                            const uint8_t expected_cli_xpk[32],
                                            const uint8_t srv_pq_sk[BVM_MLKEM768_SK_BYTES]);
BVM_API int32_t bvm_tunnel_send_frame(bvm_tunnel_ctx_t* ctx, int fd,
                                      const uint8_t* pt, size_t pt_len);
BVM_API int32_t bvm_tunnel_recv_frame(bvm_tunnel_ctx_t* ctx, int fd,
                                      uint8_t* pt_out, size_t pt_cap, size_t* out_len);

#ifdef __cplusplus
}
#endif

#endif /* BVM_TUNNEL_H */
