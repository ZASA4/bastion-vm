#include "bvm_wal.h"
#include "bvm_crypto.h"
#include "bvm_kms.h"

#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

constexpr uint8_t kWalMagic[4] = {'B', 'W', 'A', 'L'};
constexpr size_t kFrameHdrSize = 4u + 4u + 8u + 32u + 12u + 16u;  // 76 bytes

inline void store_u32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v); p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v >> 16); p[3] = static_cast<uint8_t>(v >> 24);
}
inline uint32_t load_u32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
inline void store_u64(uint8_t* p, uint64_t v) {
  for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}
inline uint64_t load_u64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (i * 8);
  return v;
}

void compute_chain(const uint8_t prev[32], uint64_t seq, const uint8_t* pt, size_t len, uint8_t out[32]) {
  std::vector<uint8_t> buf;
  buf.reserve(40u + len);
  buf.insert(buf.end(), prev, prev + 32);
  uint8_t sb[8]{}; store_u64(sb, seq);
  buf.insert(buf.end(), sb, sb + 8);
  if (len > 0 && pt != nullptr) buf.insert(buf.end(), pt, pt + len);
  bvm_sha256(buf.data(), buf.size(), out);
}

bool write_all(int fd, const uint8_t* data, size_t len) {
  size_t off = 0;
  while (off < len) {
    const ssize_t w = ::write(fd, data + off, len - off);
    if (w <= 0) return false;
    off += static_cast<size_t>(w);
  }
  return true;
}

bool read_all_file(const char* path, std::vector<uint8_t>& out) {
  const int fd = ::open(path, O_RDONLY);
  if (fd < 0) return false;
  out.clear();
  uint8_t tmp[4096];
  for (;;) {
    const ssize_t r = ::read(fd, tmp, sizeof(tmp));
    if (r < 0) { ::close(fd); return false; }
    if (r == 0) break;
    out.insert(out.end(), tmp, tmp + r);
  }
  ::close(fd);
  return true;
}

void sign_bundle_msg(const bvm_regulator_bundle_t* b, uint8_t msg[80]) {
  store_u64(msg, b->first_size);
  store_u64(msg + 8, b->second_size);
  std::memcpy(msg + 16, b->first_root, 32);
  std::memcpy(msg + 48, b->second_root, 32);
}

}  // namespace

struct bvm_wal {
  mutable std::mutex mu;
  std::string path;
  int fd = -1;
  uint8_t seg_key[32]{};
  uint64_t next_seq = 0;
  uint8_t head_chain[32]{};
  std::vector<uint8_t> leaves;  // packed 32-byte chain hashes
};

extern "C" {

BVM_API bvm_wal_t* bvm_wal_open(const char* path, const uint8_t master_key[32]) {
  if (path == nullptr || master_key == nullptr) return nullptr;
  const int fd = ::open(path, O_RDWR | O_CREAT | O_APPEND, 0600);
  if (fd < 0) return nullptr;
  auto* w = new bvm_wal();
  w->path = path;
  w->fd = fd;
  uint8_t prk[32]{};
  const uint8_t info[] = "bvm-wal-seg-v1";
  bvm_hkdf_extract(nullptr, 0, master_key, 32, prk);
  bvm_hkdf_expand(prk, info, sizeof(info) - 1u, w->seg_key, 32);
  bvm_secure_zero(prk, sizeof(prk));
  return w;
}

BVM_API void bvm_wal_close(bvm_wal_t* wal) {
  if (wal == nullptr) return;
  if (wal->fd >= 0) ::close(wal->fd);
  bvm_secure_zero(wal->seg_key, sizeof(wal->seg_key));
  delete wal;
}

BVM_API int32_t bvm_wal_append(bvm_wal_t* wal, const uint8_t* payload, size_t len,
                               uint64_t* out_seq, uint8_t out_root[32]) {
  if (wal == nullptr || (len > 0 && payload == nullptr) || len > 1048576u) {
    return BVM_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lk(wal->mu);
  const uint64_t seq = wal->next_seq;
  uint8_t nonce[12]{};
  store_u64(nonce, seq);
  uint8_t aad[40]{};
  store_u64(aad, seq);
  std::memcpy(aad + 8, wal->head_chain, 32);

  std::vector<uint8_t> frame(kFrameHdrSize + len);
  std::memcpy(frame.data(), kWalMagic, 4);
  store_u32(frame.data() + 4, static_cast<uint32_t>(len));
  store_u64(frame.data() + 8, seq);
  std::memcpy(frame.data() + 16, wal->head_chain, 32);
  std::memcpy(frame.data() + 48, nonce, 12);
  if (bvm_aead_encrypt(wal->seg_key, nonce, aad, sizeof(aad),
                       payload, len, frame.data() + kFrameHdrSize, frame.data() + 60) != BVM_OK) {
    return BVM_ERR_CRYPTO_FAIL;
  }
  if (!write_all(wal->fd, frame.data(), frame.size())) return BVM_ERR_INTERNAL;
  ::fsync(wal->fd);

  uint8_t new_chain[32]{};
  compute_chain(wal->head_chain, seq, payload, len, new_chain);
  std::memcpy(wal->head_chain, new_chain, 32);
  wal->leaves.insert(wal->leaves.end(), new_chain, new_chain + 32);
  wal->next_seq = seq + 1u;
  if (out_seq != nullptr) *out_seq = seq;
  if (out_root != nullptr) bvm_merkle_root_rfc6962(wal->leaves.data(), wal->next_seq, out_root);
  return BVM_OK;
}

BVM_API int32_t bvm_wal_recover(bvm_wal_t* wal, bvm_wal_stats_t* out_stats) {
  if (wal == nullptr || out_stats == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(wal->mu);
  std::memset(out_stats, 0, sizeof(*out_stats));
  std::vector<uint8_t> raw;
  if (!read_all_file(wal->path.c_str(), raw)) return BVM_ERR_INTERNAL;
  wal->leaves.clear();
  std::memset(wal->head_chain, 0, 32);
  wal->next_seq = 0;

  size_t off = 0;
  uint64_t trunc_bytes = 0;
  while (off < raw.size()) {
    if (raw.size() - off < kFrameHdrSize) { trunc_bytes = raw.size() - off; break; }
    const uint8_t* hdr = raw.data() + off;
    if (std::memcmp(hdr, kWalMagic, 4) != 0) { trunc_bytes = raw.size() - off; break; }
    const uint32_t plen = load_u32(hdr + 4);
    if (plen > 1048576u || raw.size() - off < kFrameHdrSize + plen) {
      trunc_bytes = raw.size() - off;
      break;
    }
    const uint64_t seq = load_u64(hdr + 8);
    if (seq != wal->next_seq || !bvm_ct_equal(hdr + 16, wal->head_chain, 32)) {
      return BVM_ERR_TAMPERED;
    }
    uint8_t aad[40]{};
    store_u64(aad, seq);
    std::memcpy(aad + 8, wal->head_chain, 32);
    std::vector<uint8_t> pt(plen);
    if (bvm_aead_decrypt(wal->seg_key, hdr + 48, aad, sizeof(aad),
                         hdr + kFrameHdrSize, plen, hdr + 60, pt.data()) != BVM_OK) {
      return BVM_ERR_TAMPERED;
    }
    uint8_t ch[32]{};
    compute_chain(wal->head_chain, seq, pt.data(), plen, ch);
    std::memcpy(wal->head_chain, ch, 32);
    wal->leaves.insert(wal->leaves.end(), ch, ch + 32);
    ++wal->next_seq;
    off += kFrameHdrSize + plen;
  }
  out_stats->recovered_count = wal->next_seq;
  out_stats->truncated_tail_bytes = trunc_bytes;
  std::memcpy(out_stats->head_chain_hash, wal->head_chain, 32);
  bvm_merkle_root_rfc6962(wal->leaves.data(), wal->next_seq, out_stats->merkle_root);
  if (trunc_bytes > 0) {
    ::close(wal->fd);
    const int tfd = ::open(wal->path.c_str(), O_RDWR);
    if (tfd >= 0) {
      if (::ftruncate(tfd, static_cast<off_t>(off)) == 0) ::fsync(tfd);
      ::close(tfd);
    }
    wal->fd = ::open(wal->path.c_str(), O_RDWR | O_CREAT | O_APPEND, 0600);
  }
  return BVM_OK;
}

BVM_API uint64_t bvm_wal_count(const bvm_wal_t* wal) {
  if (wal == nullptr) return 0;
  std::lock_guard<std::mutex> lk(wal->mu);
  return wal->next_seq;
}

BVM_API int32_t bvm_wal_root_at(const bvm_wal_t* wal, uint64_t size, uint8_t out_root[32]) {
  if (wal == nullptr || out_root == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(wal->mu);
  if (size > wal->next_seq) return BVM_ERR_NOT_FOUND;
  return bvm_merkle_root_rfc6962(wal->leaves.data(), size, out_root);
}

BVM_API int32_t bvm_wal_export_bundle(const bvm_wal_t* wal, uint64_t first_size, uint64_t second_size,
                                      const uint8_t signer_sk[64], bvm_regulator_bundle_t* out_bundle) {
  if (wal == nullptr || signer_sk == nullptr || out_bundle == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(wal->mu);
  if (first_size == 0 || first_size > second_size || second_size > wal->next_seq) return BVM_ERR_INVALID_ARG;
  std::memset(out_bundle, 0, sizeof(*out_bundle));
  out_bundle->first_size = first_size;
  out_bundle->second_size = second_size;
  bvm_merkle_root_rfc6962(wal->leaves.data(), first_size, out_bundle->first_root);
  bvm_merkle_root_rfc6962(wal->leaves.data(), second_size, out_bundle->second_root);
  const int32_t st = bvm_merkle_prove_consistency(wal->leaves.data(), first_size, second_size,
                                                  &out_bundle->consistency);
  if (st != BVM_OK) return st;
  std::memcpy(out_bundle->signer_pk, signer_sk + 32, 32);
  uint8_t msg[80]{};
  sign_bundle_msg(out_bundle, msg);
  return bvm_ed25519_sign(msg, sizeof(msg), signer_sk, out_bundle->signature);
}

}  // extern "C"
