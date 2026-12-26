#include "bvm_tls13.h"
#include "bvm_pqc.h"
#include "net/tls13_schedule.hpp"

#include <cstring>
#include <vector>

struct bvm_tls13_conn {
  bvm_tls13_cfg_t cfg{};
  uint16_t suite = BVM_TLS13_SUITE_AES256_GCM_SHA256;
  bool established = false;
  bvm_tls13_int::TrafficKeys tx{};
  bvm_tls13_int::TrafficKeys rx{};
  uint8_t peer_pk[32]{};
  ~bvm_tls13_conn() { tx.wipe(); rx.wipe(); bvm_secure_zero(cfg.local_ed_sk, 64); }
};

namespace {

using namespace bvm_tls13_int;

bool valid_suite(uint16_t s) {
  return s == BVM_TLS13_SUITE_AES256_GCM_SHA256 || s == BVM_TLS13_SUITE_CHACHA20_POLY1305_SHA256;
}

void append_cv(std::vector<uint8_t>& msg, const uint8_t ed_pk[32], const uint8_t ed_sk[64],
               const uint8_t* label, size_t l_len, const std::vector<uint8_t>& tr) {
  uint8_t th[32]{}, sign_in[96]{}, sig[64]{}; bvm_sha256(tr.data(), tr.size(), th);
  const size_t cp = l_len < 64 ? l_len : 64;
  std::memcpy(sign_in, label, cp); std::memcpy(sign_in + cp, th, 32);
  bvm_ed25519_sign(sign_in, cp + 32, ed_sk, sig);
  msg.insert(msg.end(), ed_pk, ed_pk + 32); msg.insert(msg.end(), sig, sig + 64);
}
bool verify_cv(const std::vector<uint8_t>& msg, size_t off, const uint8_t* label, size_t l_len,
               const std::vector<uint8_t>& tr, const bvm_tls13_cfg_t& cfg, uint8_t out_pk[32]) {
  if (off + 96u > msg.size()) return false;
  const uint8_t* pk = msg.data() + off; const uint8_t* sig = msg.data() + off + 32;
  if (cfg.pin_peer_pk && !bvm_ct_equal(pk, cfg.expected_peer_pk, 32)) return false;
  uint8_t th[32]{}, sign_in[96]{}; bvm_sha256(tr.data(), tr.size(), th);
  const size_t cp = l_len < 64 ? l_len : 64;
  std::memcpy(sign_in, label, cp); std::memcpy(sign_in + cp, th, 32);
  if (bvm_ed25519_verify(sign_in, cp + 32, pk, sig) != BVM_OK) return false;
  std::memcpy(out_pk, pk, 32); return true;
}

}  // namespace

extern "C" {

BVM_API bvm_tls13_conn_t* bvm_tls13_create(const bvm_tls13_cfg_t* cfg) {
  if (!cfg || !valid_suite(cfg->cipher_suite)) return nullptr;
  auto* c = new bvm_tls13_conn();
  c->cfg = *cfg;
  c->suite = cfg->cipher_suite;
  return c;
}

BVM_API void bvm_tls13_destroy(bvm_tls13_conn_t* conn) { delete conn; }

BVM_API int32_t bvm_tls13_handshake_client(bvm_tls13_conn_t* conn, int fd) {
  if (!conn || fd < 0) return BVM_ERR_INVALID_ARG;
  std::vector<uint8_t> tr;
  // ClientHello: type(1) + legacy_ver(2) + suite(2) + random(32) + hybrid_pk(1216)
  std::vector<uint8_t> ch(1 + 2 + 2 + 32 + BVM_HYBRID_KEM_PK_BYTES), hsk(BVM_HYBRID_KEM_SK_BYTES);
  ch[0] = 0x01;
  write_u16_be(ch.data() + 1, BVM_TLS13_VERSION_13);
  write_u16_be(ch.data() + 3, conn->suite);
  if (bvm_random_bytes(ch.data() + 5, 32) != BVM_OK ||
      bvm_hybrid_kem_keygen(ch.data() + 37, hsk.data()) != BVM_OK) {
    bvm_secure_zero(hsk.data(), hsk.size());
    return BVM_ERR_CRYPTO_FAIL;
  }
  if (!send_hs(fd, tr, ch)) { bvm_secure_zero(hsk.data(), hsk.size()); return BVM_ERR_INTERNAL; }

  // ServerHello: type(1) + ver(2) + suite(2) + random(32) + hybrid_ct(1120)
  std::vector<uint8_t> sh;
  if (!recv_hs(fd, tr, sh) || sh.size() != 37u + BVM_HYBRID_KEM_CT_BYTES || sh[0] != 0x02) {
    bvm_secure_zero(hsk.data(), hsk.size()); return BVM_ERR_AUTH_FAIL;
  }
  if (read_u16_be(sh.data() + 1) != BVM_TLS13_VERSION_13 || read_u16_be(sh.data() + 3) != conn->suite) {
    bvm_secure_zero(hsk.data(), hsk.size()); return BVM_ERR_AUTH_FAIL;  // downgrade rejected
  }
  uint8_t ss[32]{};
  if (bvm_hybrid_kem_decaps(sh.data() + 37, hsk.data(), ch.data() + 37, ss) != BVM_OK) {
    bvm_secure_zero(hsk.data(), hsk.size()); return BVM_ERR_CRYPTO_FAIL;
  }
  bvm_secure_zero(hsk.data(), hsk.size());

  // Server CertVerify + Finished (verified over transcript before server auth msg)
  const std::vector<uint8_t> tr_before_sauth = tr;
  std::vector<uint8_t> sauth;
  if (!recv_hs(fd, tr, sauth) || sauth.size() < 1 + 96 + 32 || sauth[0] != 0x0f) {
    bvm_secure_zero(ss, 32); return BVM_ERR_AUTH_FAIL;
  }
  static const uint8_t kSLab[] = "TLS 1.3, server CertificateVerify";
  if (!verify_cv(sauth, 1, kSLab, sizeof(kSLab) - 1, tr_before_sauth, conn->cfg, conn->peer_pk)) {
    bvm_secure_zero(ss, 32); return BVM_ERR_AUTH_FAIL;
  }
  TrafficKeys c_ap{}, s_ap{};
  compute_master_keys(ss, tr_before_sauth, c_ap, s_ap);
  uint8_t exp_fin[32]{};
  compute_finished(s_ap.secret, tr_before_sauth, exp_fin);
  if (!bvm_ct_equal(sauth.data() + 97, exp_fin, 32)) {
    bvm_secure_zero(ss, 32); return BVM_ERR_AUTH_FAIL;
  }

  // Client Finished (+ optional mTLS CertificateVerify)
  std::vector<uint8_t> cauth;
  cauth.push_back(0x14);
  if (conn->cfg.require_mtls) {
    static const uint8_t kCLab[] = "TLS 1.3, client CertificateVerify";
    append_cv(cauth, conn->cfg.local_ed_pk, conn->cfg.local_ed_sk, kCLab, sizeof(kCLab) - 1, tr);
  }
  uint8_t c_fin[32]{};
  compute_finished(c_ap.secret, tr, c_fin);
  cauth.insert(cauth.end(), c_fin, c_fin + 32);
  if (!send_hs(fd, tr, cauth)) { bvm_secure_zero(ss, 32); return BVM_ERR_INTERNAL; }
  conn->tx = c_ap; conn->rx = s_ap; conn->established = true;
  bvm_secure_zero(ss, 32);
  return BVM_OK;
}

BVM_API int32_t bvm_tls13_handshake_server(bvm_tls13_conn_t* conn, int fd) {
  if (!conn || fd < 0) return BVM_ERR_INVALID_ARG;
  std::vector<uint8_t> tr, ch;
  if (!recv_hs(fd, tr, ch) || ch.size() != 37u + BVM_HYBRID_KEM_PK_BYTES || ch[0] != 0x01) {
    return BVM_ERR_AUTH_FAIL;
  }
  if (read_u16_be(ch.data() + 1) != BVM_TLS13_VERSION_13 || !valid_suite(read_u16_be(ch.data() + 3))) {
    return BVM_ERR_AUTH_FAIL;
  }
  conn->suite = read_u16_be(ch.data() + 3);
  std::vector<uint8_t> sh(37u + BVM_HYBRID_KEM_CT_BYTES);
  sh[0] = 0x02;
  write_u16_be(sh.data() + 1, BVM_TLS13_VERSION_13);
  write_u16_be(sh.data() + 3, conn->suite);
  uint8_t ss[32]{};
  if (bvm_random_bytes(sh.data() + 5, 32) != BVM_OK ||
      bvm_hybrid_kem_encaps(ch.data() + 37, sh.data() + 37, ss) != BVM_OK) {
    return BVM_ERR_CRYPTO_FAIL;
  }
  if (!send_hs(fd, tr, sh)) { bvm_secure_zero(ss, 32); return BVM_ERR_INTERNAL; }

  const std::vector<uint8_t> tr_before_sauth = tr;
  TrafficKeys c_ap{}, s_ap{};
  compute_master_keys(ss, tr_before_sauth, c_ap, s_ap);
  std::vector<uint8_t> sauth; sauth.push_back(0x0f);
  static const uint8_t kSLab[] = "TLS 1.3, server CertificateVerify";
  append_cv(sauth, conn->cfg.local_ed_pk, conn->cfg.local_ed_sk, kSLab, sizeof(kSLab) - 1, tr_before_sauth);
  uint8_t s_fin[32]{};
  compute_finished(s_ap.secret, tr_before_sauth, s_fin);
  sauth.insert(sauth.end(), s_fin, s_fin + 32);
  if (!send_hs(fd, tr, sauth)) { bvm_secure_zero(ss, 32); return BVM_ERR_INTERNAL; }

  const std::vector<uint8_t> tr_before_cauth = tr;
  std::vector<uint8_t> cauth;
  if (!recv_hs(fd, tr, cauth) || cauth.empty() || cauth[0] != 0x14) {
    bvm_secure_zero(ss, 32); return BVM_ERR_AUTH_FAIL;
  }
  size_t off = 1;
  if (conn->cfg.require_mtls) {
    static const uint8_t kCLab[] = "TLS 1.3, client CertificateVerify";
    if (!verify_cv(cauth, off, kCLab, sizeof(kCLab) - 1, tr_before_cauth, conn->cfg, conn->peer_pk)) {
      bvm_secure_zero(ss, 32); return BVM_ERR_AUTH_FAIL;
    }
    off += 96u;
  }
  if (off + 32u != cauth.size()) { bvm_secure_zero(ss, 32); return BVM_ERR_AUTH_FAIL; }
  uint8_t exp_cfin[32]{};
  compute_finished(c_ap.secret, tr_before_cauth, exp_cfin);
  if (!bvm_ct_equal(cauth.data() + off, exp_cfin, 32)) {
    bvm_secure_zero(ss, 32); return BVM_ERR_AUTH_FAIL;
  }
  conn->tx = s_ap; conn->rx = c_ap; conn->established = true;
  bvm_secure_zero(ss, 32);
  return BVM_OK;
}

BVM_API int32_t bvm_tls13_seal_record(const bvm_tls13_conn_t* conn, uint8_t rtype, uint64_t seq,
    const uint8_t* pt, size_t len, uint8_t* frame_out, size_t out_cap, size_t* out_len) {
  if (!conn || !conn->established || !frame_out || !out_len || len > BVM_TLS13_MAX_RECORD_PLAIN) return BVM_ERR_INVALID_ARG;
  const size_t body_len = len + 1u + 16u;
  if (out_cap < 5u + body_len) return BVM_ERR_BUFFER_TOO_SMALL;
  frame_out[0] = BVM_TLS13_RT_APP_DATA; frame_out[1] = 0x03; frame_out[2] = 0x03;
  write_u16_be(frame_out + 3, static_cast<uint16_t>(body_len));
  std::vector<uint8_t> inner(len + 1u);
  if (len > 0 && pt != nullptr) std::memcpy(inner.data(), pt, len);
  inner[len] = rtype;
  const int32_t rc = aead_seal(conn->suite, conn->tx.key, conn->tx.iv, seq, frame_out,
                               inner.data(), inner.size(), frame_out + 5, frame_out + 5 + inner.size());
  *out_len = 5u + body_len;
  return rc;
}

BVM_API int32_t bvm_tls13_open_record(bvm_tls13_conn_t* conn, const uint8_t* frame, size_t frame_len,
    uint8_t* out_rtype, uint8_t* pt_out, size_t pt_cap, size_t* out_len) {
  if (!conn || !conn->established || !frame || !out_rtype || !out_len || frame_len < 5u + 17u) return BVM_ERR_INVALID_ARG;
  const uint16_t body_len = read_u16_be(frame + 3);
  if (frame[0] != BVM_TLS13_RT_APP_DATA || frame_len != 5u + body_len || body_len < 17u) return BVM_ERR_AUTH_FAIL;
  const size_t enc_len = body_len - 16u;
  std::vector<uint8_t> inner(enc_len);
  const int32_t rc = aead_open(conn->suite, conn->rx.key, conn->rx.iv, conn->rx.seq, frame,
                               frame + 5, enc_len, frame + 5 + enc_len, inner.data());
  if (rc != BVM_OK) return rc;
  const size_t plen = enc_len - 1u;
  if (plen > pt_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  *out_rtype = inner[plen];
  *out_len = plen;
  if (plen > 0 && pt_out != nullptr) std::memcpy(pt_out, inner.data(), plen);
  ++conn->rx.seq;
  return BVM_OK;
}

BVM_API int32_t bvm_tls13_write(bvm_tls13_conn_t* conn, int fd, const uint8_t* data, size_t len) {
  if (!conn || !conn->established || fd < 0) return BVM_ERR_INVALID_ARG;
  std::vector<uint8_t> frame(5u + len + 17u); size_t flen = 0;
  const int32_t rc = bvm_tls13_seal_record(conn, BVM_TLS13_RT_APP_DATA, conn->tx.seq, data, len, frame.data(), frame.size(), &flen);
  if (rc != BVM_OK) return rc;
  ++conn->tx.seq;
  return send_all(fd, frame.data(), flen) ? BVM_OK : BVM_ERR_INTERNAL;
}
BVM_API int32_t bvm_tls13_read(bvm_tls13_conn_t* conn, int fd, uint8_t* out, size_t cap, size_t* out_len) {
  if (!conn || !conn->established || fd < 0 || !out_len) return BVM_ERR_INVALID_ARG;
  for (;;) {
    uint8_t hdr[5]{}; if (!recv_all(fd, hdr, 5)) return BVM_ERR_INTERNAL;
    const uint16_t blen = read_u16_be(hdr + 3);
    if (blen < 17u || blen > BVM_TLS13_MAX_RECORD_PLAIN + 17u) return BVM_ERR_AUTH_FAIL;
    std::vector<uint8_t> frame(5u + blen); std::memcpy(frame.data(), hdr, 5);
    if (!recv_all(fd, frame.data() + 5, blen)) return BVM_ERR_INTERNAL;
    uint8_t rtype = 0;
    const int32_t rc = bvm_tls13_open_record(conn, frame.data(), frame.size(), &rtype, out, cap, out_len);
    if (rc != BVM_OK) return rc;
    if (rtype == BVM_TLS13_RT_KEY_UPDATE) { step_traffic_secret(conn->rx); continue; }
    return BVM_OK;
  }
}
BVM_API int32_t bvm_tls13_key_update(bvm_tls13_conn_t* conn, int fd) {
  if (!conn || !conn->established || fd < 0) return BVM_ERR_INVALID_ARG;
  uint8_t ku = 1, frame[23]{}; size_t flen = 0;
  const int32_t rc = bvm_tls13_seal_record(conn, BVM_TLS13_RT_KEY_UPDATE, conn->tx.seq, &ku, 1, frame, sizeof(frame), &flen);
  if (rc != BVM_OK) return rc;
  ++conn->tx.seq;
  if (!send_all(fd, frame, flen)) return BVM_ERR_INTERNAL;
  step_traffic_secret(conn->tx);
  return BVM_OK;
}
BVM_API uint16_t bvm_tls13_active_suite(const bvm_tls13_conn_t* c) { return c ? c->suite : 0u; }
BVM_API uint64_t bvm_tls13_tx_seq(const bvm_tls13_conn_t* c) { return c ? c->tx.seq : 0u; }
BVM_API uint64_t bvm_tls13_rx_seq(const bvm_tls13_conn_t* c) { return c ? c->rx.seq : 0u; }
BVM_API int32_t bvm_tls13_pin_peer_key(bvm_tls13_conn_t* c, const uint8_t pk[32]) {
  if (!c || !pk) return BVM_ERR_INVALID_ARG;
  std::memcpy(c->cfg.expected_peer_pk, pk, 32); c->cfg.pin_peer_pk = 1; return BVM_OK;
}
}  // extern "C"
