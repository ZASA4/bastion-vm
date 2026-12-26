#ifndef BVM_TLS13_SCHEDULE_HPP
#define BVM_TLS13_SCHEDULE_HPP

#include "bvm_aes_gcm.h"
#include "bvm_crypto.h"
#include "bvm_kms.h"
#include "bvm_tls13.h"

#include <cstring>
#include <sys/socket.h>
#include <vector>

namespace bvm_tls13_int {

struct TrafficKeys {
  uint8_t secret[32]{};
  uint8_t key[32]{};
  uint8_t iv[12]{};
  uint64_t seq = 0;
  void wipe() { bvm_secure_zero(secret, 32); bvm_secure_zero(key, 32); bvm_secure_zero(iv, 12); }
};

inline int32_t hkdf_expand_label(const uint8_t secret[32], const char* label,
                                 const uint8_t* ctx, size_t ctx_len,
                                 uint8_t* out, size_t out_len) {
  const size_t ll = std::strlen(label);
  const size_t full_ll = 6u + ll;  // "tls13 " + label
  const size_t total = 4u + full_ll + ctx_len;
  uint8_t info[512]{};
  if (total > sizeof(info) || full_ll > 255u || ctx_len > 255u) return BVM_ERR_INVALID_ARG;
  info[0] = static_cast<uint8_t>((out_len >> 8) & 0xffu);
  info[1] = static_cast<uint8_t>(out_len & 0xffu);
  info[2] = static_cast<uint8_t>(full_ll);
  std::memcpy(info + 3u, "tls13 ", 6u);
  std::memcpy(info + 9u, label, ll);
  info[9u + ll] = static_cast<uint8_t>(ctx_len);
  if (ctx_len > 0 && ctx != nullptr) std::memcpy(info + 10u + ll, ctx, ctx_len);
  return bvm_hkdf_expand(secret, info, total, out, out_len);
}

inline void derive_secret(const uint8_t secret[32], const char* label,
                          const uint8_t* transcript, size_t t_len, uint8_t out[32]) {
  uint8_t th[32]{};
  bvm_sha256(transcript, t_len, th);
  hkdf_expand_label(secret, label, th, 32, out, 32);
}

inline void derive_traffic_keys(const uint8_t secret[32], TrafficKeys& tk) {
  std::memcpy(tk.secret, secret, 32);
  hkdf_expand_label(secret, "key", nullptr, 0, tk.key, 32);
  hkdf_expand_label(secret, "iv", nullptr, 0, tk.iv, 12);
  tk.seq = 0;
}

inline void step_traffic_secret(TrafficKeys& tk) {
  uint8_t next[32]{};
  hkdf_expand_label(tk.secret, "traffic upd", nullptr, 0, next, 32);
  derive_traffic_keys(next, tk);
  bvm_secure_zero(next, 32);
}

inline void xor_nonce(const uint8_t iv[12], uint64_t seq, uint8_t nonce_out[12]) {
  std::memcpy(nonce_out, iv, 12);
  for (int i = 0; i < 8; ++i) {
    nonce_out[11 - i] ^= static_cast<uint8_t>((seq >> (i * 8)) & 0xffu);
  }
}

inline bool send_all(int fd, const void* buf, size_t n) {
  const uint8_t* p = static_cast<const uint8_t*>(buf);
  while (n > 0) {
    const ssize_t w = ::send(fd, p, n, 0);
    if (w <= 0) return false;
    p += static_cast<size_t>(w);
    n -= static_cast<size_t>(w);
  }
  return true;
}

inline bool recv_all(int fd, void* buf, size_t n) {
  uint8_t* p = static_cast<uint8_t*>(buf);
  while (n > 0) {
    const ssize_t r = ::recv(fd, p, n, 0);
    if (r <= 0) return false;
    p += static_cast<size_t>(r);
    n -= static_cast<size_t>(r);
  }
  return true;
}

inline int32_t aead_seal(uint16_t suite, const uint8_t key[32], const uint8_t iv[12],
                         uint64_t seq, const uint8_t aad[5], const uint8_t* pt, size_t len,
                         uint8_t* ct, uint8_t tag[16]) {
  uint8_t nonce[12]{}; xor_nonce(iv, seq, nonce);
  if (suite == BVM_TLS13_SUITE_AES256_GCM_SHA256) {
    return bvm_aes256_gcm_encrypt(key, nonce, aad, 5, pt, len, ct, tag);
  }
  return bvm_aead_encrypt(key, nonce, aad, 5, pt, len, ct, tag);
}

inline int32_t aead_open(uint16_t suite, const uint8_t key[32], const uint8_t iv[12],
                         uint64_t seq, const uint8_t aad[5], const uint8_t* ct, size_t len,
                         const uint8_t tag[16], uint8_t* pt) {
  uint8_t nonce[12]{}; xor_nonce(iv, seq, nonce);
  if (suite == BVM_TLS13_SUITE_AES256_GCM_SHA256) {
    return bvm_aes256_gcm_decrypt(key, nonce, aad, 5, ct, len, tag, pt);
  }
  return bvm_aead_decrypt(key, nonce, aad, 5, ct, len, tag, pt);
}

inline void write_u16_be(uint8_t* p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }
inline uint16_t read_u16_be(const uint8_t* p) { return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]); }

inline bool send_hs(int fd, std::vector<uint8_t>& transcript, const std::vector<uint8_t>& msg) {
  uint8_t hdr[5]{BVM_TLS13_RT_HANDSHAKE, 0x03, 0x03, uint8_t(msg.size() >> 8), uint8_t(msg.size())};
  transcript.insert(transcript.end(), msg.begin(), msg.end());
  return send_all(fd, hdr, 5) && send_all(fd, msg.data(), msg.size());
}

inline bool recv_hs(int fd, std::vector<uint8_t>& transcript, std::vector<uint8_t>& out_msg) {
  uint8_t hdr[5]{};
  if (!recv_all(fd, hdr, 5) || hdr[0] != BVM_TLS13_RT_HANDSHAKE) return false;
  const uint16_t len = read_u16_be(hdr + 3);
  if (len == 0 || len > 8192u) return false;
  out_msg.resize(len);
  if (!recv_all(fd, out_msg.data(), len)) return false;
  transcript.insert(transcript.end(), out_msg.begin(), out_msg.end());
  return true;
}

inline void compute_finished(const uint8_t traffic_secret[32], const std::vector<uint8_t>& tr, uint8_t out_mac[32]) {
  uint8_t fkey[32]{}, th[32]{};
  hkdf_expand_label(traffic_secret, "finished", nullptr, 0, fkey, 32);
  bvm_sha256(tr.data(), tr.size(), th);
  bvm_hmac_sha256(fkey, 32, th, 32, out_mac);
  bvm_secure_zero(fkey, 32);
}

inline void compute_master_keys(const uint8_t shared_ss[32], const std::vector<uint8_t>& tr,
                                TrafficKeys& c_ap, TrafficKeys& s_ap) {
  uint8_t zero[32]{}, early[32]{}, derived[32]{}, hs_sec[32]{}, derived2[32]{}, master[32]{};
  bvm_hkdf_extract(zero, 32, zero, 32, early);
  derive_secret(early, "derived", nullptr, 0, derived);
  bvm_hkdf_extract(derived, 32, shared_ss, 32, hs_sec);
  derive_secret(hs_sec, "derived", nullptr, 0, derived2);
  bvm_hkdf_extract(derived2, 32, zero, 32, master);
  uint8_t c_sec[32]{}, s_sec[32]{};
  derive_secret(master, "c ap traffic", tr.data(), tr.size(), c_sec);
  derive_secret(master, "s ap traffic", tr.data(), tr.size(), s_sec);
  derive_traffic_keys(c_sec, c_ap);
  derive_traffic_keys(s_sec, s_ap);
  bvm_secure_zero(hs_sec, 32); bvm_secure_zero(master, 32);
  bvm_secure_zero(c_sec, 32); bvm_secure_zero(s_sec, 32);
}

}  // namespace bvm_tls13_int

#endif  // BVM_TLS13_SCHEDULE_HPP
