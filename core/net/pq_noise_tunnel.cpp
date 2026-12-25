#include "bvm_tunnel.h"
#include "bvm_crypto.h"
#include "bvm_kms.h"

#include <cstring>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace {

inline void put_le32(uint8_t* p, uint32_t v) { std::memcpy(p, &v, 4); }
inline void put_le64(uint8_t* p, uint64_t v) { std::memcpy(p, &v, 8); }
inline uint32_t get_le32(const uint8_t* p) { uint32_t v = 0; std::memcpy(&v, p, 4); return v; }
inline uint64_t get_le64(const uint8_t* p) { uint64_t v = 0; std::memcpy(&v, p, 8); return v; }

inline void make_nonce12(uint64_t seq, uint8_t out[12]) {
  std::memset(out, 0, 4);
  put_le64(out + 4, seq);
}

inline void hkdf_sha256(const uint8_t* ikm, size_t ikm_len,
                        const uint8_t* info, size_t info_len,
                        uint8_t* okm, size_t okm_len) {
  uint8_t prk[32]{};
  bvm_hkdf_extract(nullptr, 0, ikm, ikm_len, prk);
  bvm_hkdf_expand(prk, info, info_len, okm, okm_len);
  bvm_secure_zero(prk, sizeof(prk));
}

void derive_id_key(const uint8_t dh_es[32], const uint8_t pq_ss[32], uint8_t out_key[32]) {
  uint8_t ikm[64]{};
  std::memcpy(ikm, dh_es, 32);
  std::memcpy(ikm + 32, pq_ss, 32);
  const uint8_t info[] = "bvm-noise-ik-id-v1";
  hkdf_sha256(ikm, sizeof(ikm), info, sizeof(info) - 1u, out_key, 32);
  bvm_secure_zero(ikm, sizeof(ikm));
}

void derive_session_keys(const uint8_t dh_es[32], const uint8_t dh_ss[32],
                         const uint8_t pq_ss[32], const uint8_t ce_pk[32],
                         const uint8_t srv_pk[32], const uint8_t cli_pk[32],
                         uint8_t c2s[32], uint8_t s2c[32], uint8_t sid[32], uint8_t ack[32]) {
  uint8_t ikm[192]{}, okm[96]{}, th[32]{};
  std::memcpy(ikm + 0, dh_es, 32);   std::memcpy(ikm + 32, dh_ss, 32);
  std::memcpy(ikm + 64, pq_ss, 32);  std::memcpy(ikm + 96, ce_pk, 32);
  std::memcpy(ikm + 128, srv_pk, 32); std::memcpy(ikm + 160, cli_pk, 32);
  const uint8_t info[] = "bvm-noise-ik-pq-keys-v1";
  hkdf_sha256(ikm, sizeof(ikm), info, sizeof(info) - 1u, okm, sizeof(okm));
  std::memcpy(c2s, okm, 32); std::memcpy(s2c, okm + 32, 32); std::memcpy(sid, okm + 64, 32);
  bvm_sha3_256(ikm, sizeof(ikm), th);
  bvm_hmac_sha256(s2c, 32, th, 32, ack);
  bvm_secure_zero(ikm, sizeof(ikm)); bvm_secure_zero(okm, sizeof(okm));
}

void ratchet_key(uint8_t key[32]) {
  uint8_t next[32]{};
  const uint8_t info[] = "bvm-tunnel-rekey-v1";
  hkdf_sha256(key, 32, info, sizeof(info) - 1u, next, 32);
  std::memcpy(key, next, 32);
  bvm_secure_zero(next, sizeof(next));
}

bool send_all(int fd, const uint8_t* buf, size_t len) {
  size_t sent = 0;
  while (sent < len) {
    const ssize_t n = ::send(fd, buf + sent, len - sent, 0);
    if (n <= 0) return false;
    sent += static_cast<size_t>(n);
  }
  return true;
}

bool recv_all(int fd, uint8_t* buf, size_t len) {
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

BVM_API int32_t bvm_tunnel_init(bvm_tunnel_ctx_t* ctx, uint32_t role,
                                const uint8_t static_sk[32]) {
  if (ctx == nullptr || static_sk == nullptr) return BVM_ERR_INVALID_ARG;
  if (role != BVM_TUNNEL_CLIENT && role != BVM_TUNNEL_SERVER) return BVM_ERR_INVALID_ARG;
  std::memset(ctx, 0, sizeof(*ctx));
  ctx->role = role;
  std::memcpy(ctx->static_sk, static_sk, 32);
  ctx->rekey_interval = 1000u;
  return bvm_x25519_pubkey(ctx->static_sk, ctx->static_pk);
}

BVM_API void bvm_tunnel_destroy(bvm_tunnel_ctx_t* ctx) {
  if (ctx == nullptr) return;
  bvm_secure_zero(ctx, sizeof(*ctx));
}

BVM_API int32_t bvm_tunnel_set_rekey_interval(bvm_tunnel_ctx_t* ctx, uint64_t interval) {
  if (ctx == nullptr || interval == 0) return BVM_ERR_INVALID_ARG;
  ctx->rekey_interval = interval;
  return BVM_OK;
}

BVM_API int32_t bvm_tunnel_client_hello(bvm_tunnel_ctx_t* ctx,
                                        const uint8_t srv_xpk[32],
                                        const uint8_t srv_pq_pk[BVM_MLKEM768_PK_BYTES],
                                        uint8_t hello_out[BVM_TUNNEL_CLIENT_HELLO_BYTES],
                                        uint8_t expected_ack[BVM_TUNNEL_SERVER_ACK_BYTES]) {
  if (ctx == nullptr || srv_xpk == nullptr || srv_pq_pk == nullptr ||
      hello_out == nullptr || expected_ack == nullptr) return BVM_ERR_INVALID_ARG;
  if (ctx->role != BVM_TUNNEL_CLIENT) return BVM_ERR_INVALID_ARG;
  uint8_t eph_sk[32]{}, eph_pk[32]{}, dh_es[32]{}, dh_ss[32]{}, pq_ss[32]{}, id_key[32]{};
  uint8_t nonce[12]{};
  if (bvm_random_bytes(eph_sk, 32) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  int32_t rc = bvm_x25519_pubkey(eph_sk, eph_pk);
  if (rc == BVM_OK) rc = bvm_x25519_scalarmult(eph_sk, srv_xpk, dh_es);
  if (rc == BVM_OK) rc = bvm_x25519_scalarmult(ctx->static_sk, srv_xpk, dh_ss);
  if (rc == BVM_OK) rc = bvm_mlkem768_encaps(srv_pq_pk, hello_out + 32u, pq_ss);
  if (rc == BVM_OK) {
    std::memcpy(hello_out, eph_pk, 32);
    derive_id_key(dh_es, pq_ss, id_key);
    bvm_aead_encrypt(id_key, nonce, eph_pk, 32, ctx->static_pk, 32,
                     hello_out + 32u + BVM_MLKEM768_CT_BYTES,
                     hello_out + 32u + BVM_MLKEM768_CT_BYTES + 32u);
    derive_session_keys(dh_es, dh_ss, pq_ss, eph_pk, srv_xpk, ctx->static_pk,
                        ctx->tx_key, ctx->rx_key, ctx->session_id, expected_ack);
  }
  bvm_secure_zero(eph_sk, sizeof(eph_sk));
  bvm_secure_zero(dh_es, sizeof(dh_es));
  bvm_secure_zero(dh_ss, sizeof(dh_ss));
  bvm_secure_zero(pq_ss, sizeof(pq_ss));
  bvm_secure_zero(id_key, sizeof(id_key));
  return rc;
}

BVM_API int32_t bvm_tunnel_server_accept(bvm_tunnel_ctx_t* ctx,
                                         const uint8_t expected_cli_xpk[32],
                                         const uint8_t srv_pq_sk[BVM_MLKEM768_SK_BYTES],
                                         const uint8_t hello_in[BVM_TUNNEL_CLIENT_HELLO_BYTES],
                                         uint8_t ack_out[BVM_TUNNEL_SERVER_ACK_BYTES]) {
  if (ctx == nullptr || expected_cli_xpk == nullptr || srv_pq_sk == nullptr ||
      hello_in == nullptr || ack_out == nullptr) return BVM_ERR_INVALID_ARG;
  if (ctx->role != BVM_TUNNEL_SERVER) return BVM_ERR_INVALID_ARG;
  const uint8_t* ce_pk = hello_in;
  const uint8_t* pq_ct = hello_in + 32u;
  const uint8_t* enc_cpk = hello_in + 32u + BVM_MLKEM768_CT_BYTES;
  const uint8_t* tag = enc_cpk + 32u;
  uint8_t dh_es[32]{}, dh_ss[32]{}, pq_ss[32]{}, id_key[32]{}, cli_pk[32]{}, nonce[12]{};
  int32_t rc = bvm_x25519_scalarmult(ctx->static_sk, ce_pk, dh_es);
  if (rc == BVM_OK) rc = bvm_mlkem768_decaps(pq_ct, srv_pq_sk, pq_ss);
  if (rc == BVM_OK) {
    derive_id_key(dh_es, pq_ss, id_key);
    rc = bvm_aead_decrypt(id_key, nonce, ce_pk, 32, enc_cpk, 32, tag, cli_pk);
  }
  if (rc == BVM_OK && !bvm_ct_equal(cli_pk, expected_cli_xpk, 32)) rc = BVM_ERR_AUTH_FAIL;
  if (rc == BVM_OK) rc = bvm_x25519_scalarmult(ctx->static_sk, cli_pk, dh_ss);
  if (rc == BVM_OK) {
    derive_session_keys(dh_es, dh_ss, pq_ss, ce_pk, ctx->static_pk, cli_pk,
                        ctx->rx_key, ctx->tx_key, ctx->session_id, ack_out);
    ctx->established = 1u;
  }
  bvm_secure_zero(dh_es, sizeof(dh_es));
  bvm_secure_zero(dh_ss, sizeof(dh_ss));
  bvm_secure_zero(pq_ss, sizeof(pq_ss));
  bvm_secure_zero(id_key, sizeof(id_key));
  return rc;
}

BVM_API int32_t bvm_tunnel_client_finish(bvm_tunnel_ctx_t* ctx,
                                         const uint8_t ack_in[BVM_TUNNEL_SERVER_ACK_BYTES],
                                         const uint8_t expected_ack[BVM_TUNNEL_SERVER_ACK_BYTES]) {
  if (ctx == nullptr || ack_in == nullptr || expected_ack == nullptr) return BVM_ERR_INVALID_ARG;
  if (!bvm_ct_equal(ack_in, expected_ack, BVM_TUNNEL_SERVER_ACK_BYTES)) return BVM_ERR_AUTH_FAIL;
  ctx->established = 1u;
  return BVM_OK;
}

BVM_API int32_t bvm_tunnel_seal(bvm_tunnel_ctx_t* ctx,
                                const uint8_t* pt, size_t pt_len,
                                uint8_t* frame_out, size_t frame_cap, size_t* out_len) {
  if (ctx == nullptr || !ctx->established || frame_out == nullptr || out_len == nullptr) return BVM_ERR_INVALID_ARG;
  if ((pt_len > 0 && pt == nullptr) || pt_len > BVM_TUNNEL_MAX_PAYLOAD) return BVM_ERR_INVALID_ARG;
  const size_t total = BVM_TUNNEL_FRAME_HDR_BYTES + pt_len + BVM_TUNNEL_TAG_BYTES;
  if (frame_cap < total) return BVM_ERR_BUFFER_TOO_SMALL;
  const uint64_t seq = ++ctx->tx_nonce;
  const uint8_t rekey = (seq > 1u && ((seq - 1u) % ctx->rekey_interval) == 0u) ? 1u : 0u;
  if (rekey) { ratchet_key(ctx->tx_key); ++ctx->tx_rekey_count; }
  put_le64(frame_out, seq);
  put_le32(frame_out + 8, static_cast<uint32_t>(pt_len));
  frame_out[12] = rekey;
  uint8_t nonce[12]{};
  make_nonce12(seq, nonce);
  const int32_t rc = bvm_aead_encrypt(ctx->tx_key, nonce, frame_out, BVM_TUNNEL_FRAME_HDR_BYTES,
                                      pt, pt_len, frame_out + BVM_TUNNEL_FRAME_HDR_BYTES,
                                      frame_out + BVM_TUNNEL_FRAME_HDR_BYTES + pt_len);
  if (rc == BVM_OK) *out_len = total;
  return rc;
}

BVM_API int32_t bvm_tunnel_open(bvm_tunnel_ctx_t* ctx,
                                const uint8_t* frame_in, size_t frame_len,
                                uint8_t* pt_out, size_t pt_cap, size_t* out_len) {
  if (ctx == nullptr || !ctx->established || frame_in == nullptr || out_len == nullptr) return BVM_ERR_INVALID_ARG;
  if (frame_len < BVM_TUNNEL_FRAME_HDR_BYTES + BVM_TUNNEL_TAG_BYTES) return BVM_ERR_TAMPERED;
  const uint64_t seq = get_le64(frame_in);
  const uint32_t pt_len = get_le32(frame_in + 8);
  const uint8_t rekey = frame_in[12];
  if (seq == 0 || pt_len > BVM_TUNNEL_MAX_PAYLOAD) return BVM_ERR_TAMPERED;
  if (frame_len != BVM_TUNNEL_FRAME_HDR_BYTES + static_cast<size_t>(pt_len) + BVM_TUNNEL_TAG_BYTES) {
    return BVM_ERR_TAMPERED;
  }
  if (pt_cap < pt_len) return BVM_ERR_BUFFER_TOO_SMALL;
  if (seq <= ctx->rx_max_nonce) {
    const uint64_t diff = ctx->rx_max_nonce - seq;
    if (diff >= 64u || (ctx->rx_window & (1ULL << diff)) != 0u) return BVM_ERR_REPLAY_CONFLICT;
  }
  uint8_t cand_key[32]{};
  std::memcpy(cand_key, ctx->rx_key, 32);
  if (rekey) ratchet_key(cand_key);
  uint8_t nonce[12]{};
  make_nonce12(seq, nonce);
  const int32_t rc = bvm_aead_decrypt(cand_key, nonce, frame_in, BVM_TUNNEL_FRAME_HDR_BYTES,
                                      frame_in + BVM_TUNNEL_FRAME_HDR_BYTES, pt_len,
                                      frame_in + BVM_TUNNEL_FRAME_HDR_BYTES + pt_len, pt_out);
  if (rc != BVM_OK) { bvm_secure_zero(cand_key, 32); return rc; }
  if (rekey) { std::memcpy(ctx->rx_key, cand_key, 32); ++ctx->rx_rekey_count; }
  bvm_secure_zero(cand_key, 32);
  if (seq > ctx->rx_max_nonce) {
    const uint64_t shift = seq - ctx->rx_max_nonce;
    ctx->rx_window = (shift >= 64u) ? 1ULL : ((ctx->rx_window << shift) | 1ULL);
    ctx->rx_max_nonce = seq;
  } else {
    ctx->rx_window |= (1ULL << (ctx->rx_max_nonce - seq));
  }
  *out_len = pt_len;
  return BVM_OK;
}

BVM_API int32_t bvm_tunnel_handshake_client(bvm_tunnel_ctx_t* ctx, int fd,
                                            const uint8_t srv_xpk[32],
                                            const uint8_t srv_pq_pk[BVM_MLKEM768_PK_BYTES]) {
  uint8_t hello[BVM_TUNNEL_CLIENT_HELLO_BYTES]{}, exp_ack[32]{}, ack[32]{};
  int32_t rc = bvm_tunnel_client_hello(ctx, srv_xpk, srv_pq_pk, hello, exp_ack);
  if (rc != BVM_OK) return rc;
  if (!send_all(fd, hello, sizeof(hello)) || !recv_all(fd, ack, sizeof(ack))) return BVM_ERR_INTERNAL;
  return bvm_tunnel_client_finish(ctx, ack, exp_ack);
}

BVM_API int32_t bvm_tunnel_handshake_server(bvm_tunnel_ctx_t* ctx, int fd,
                                            const uint8_t expected_cli_xpk[32],
                                            const uint8_t srv_pq_sk[BVM_MLKEM768_SK_BYTES]) {
  uint8_t hello[BVM_TUNNEL_CLIENT_HELLO_BYTES]{}, ack[32]{};
  if (!recv_all(fd, hello, sizeof(hello))) return BVM_ERR_INTERNAL;
  int32_t rc = bvm_tunnel_server_accept(ctx, expected_cli_xpk, srv_pq_sk, hello, ack);
  if (rc != BVM_OK) return rc;
  return send_all(fd, ack, sizeof(ack)) ? BVM_OK : BVM_ERR_INTERNAL;
}

BVM_API int32_t bvm_tunnel_send_frame(bvm_tunnel_ctx_t* ctx, int fd,
                                      const uint8_t* pt, size_t pt_len) {
  std::vector<uint8_t> frame(BVM_TUNNEL_FRAME_HDR_BYTES + pt_len + BVM_TUNNEL_TAG_BYTES);
  size_t flen = 0;
  int32_t rc = bvm_tunnel_seal(ctx, pt, pt_len, frame.data(), frame.size(), &flen);
  if (rc != BVM_OK) return rc;
  return send_all(fd, frame.data(), flen) ? BVM_OK : BVM_ERR_INTERNAL;
}

BVM_API int32_t bvm_tunnel_recv_frame(bvm_tunnel_ctx_t* ctx, int fd,
                                      uint8_t* pt_out, size_t pt_cap, size_t* out_len) {
  uint8_t hdr[BVM_TUNNEL_FRAME_HDR_BYTES]{};
  if (!recv_all(fd, hdr, sizeof(hdr))) return BVM_ERR_INTERNAL;
  const uint32_t pt_len = get_le32(hdr + 8);
  if (pt_len > BVM_TUNNEL_MAX_PAYLOAD) return BVM_ERR_TAMPERED;
  std::vector<uint8_t> frame(BVM_TUNNEL_FRAME_HDR_BYTES + static_cast<size_t>(pt_len) + BVM_TUNNEL_TAG_BYTES);
  std::memcpy(frame.data(), hdr, sizeof(hdr));
  if (!recv_all(fd, frame.data() + sizeof(hdr), static_cast<size_t>(pt_len) + BVM_TUNNEL_TAG_BYTES)) {
    return BVM_ERR_INTERNAL;
  }
  return bvm_tunnel_open(ctx, frame.data(), frame.size(), pt_out, pt_cap, out_len);
}

}  // extern "C"
