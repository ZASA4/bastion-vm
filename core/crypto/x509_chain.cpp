#include "bvm_x509.h"
#include "bvm_auth.h"
#include "bvm_crypto.h"
#include "bvm_tls13.h"
#include "crypto/asn1_der.hpp"

#include <cstring>
#include <vector>

namespace {

using namespace bvm_der;

constexpr uint8_t OID_ED25519[3] = {0x2b, 0x65, 0x70};
constexpr uint8_t OID_CN[3] = {0x55, 0x04, 0x03};

void write_alg_ed25519(std::vector<uint8_t>& out) {
  std::vector<uint8_t> body;
  write_tlv(body, TAG_OID, OID_ED25519, sizeof(OID_ED25519));
  write_tlv(out, TAG_SEQ, body.data(), body.size());
}

void write_name_cn(std::vector<uint8_t>& out, const char* cn) {
  std::vector<uint8_t> atv, atv_seq, rdn;
  write_tlv(atv, TAG_OID, OID_CN, sizeof(OID_CN));
  write_tlv(atv, TAG_UTF8STR, reinterpret_cast<const uint8_t*>(cn), std::strlen(cn));
  write_tlv(atv_seq, TAG_SEQ, atv.data(), atv.size());
  write_tlv(rdn, TAG_SET, atv_seq.data(), atv_seq.size());
  write_tlv(out, TAG_SEQ, rdn.data(), rdn.size());
}

bool read_cn(const uint8_t* buf, size_t end, const Tlv& seq, char* dst, size_t cap) {
  if (seq.tag != TAG_SEQ || end == 0u) return false;
  Tlv rdn{}, atv{}, oid{}, val{};
  if (!read_tlv(buf, end, seq.val_off, rdn) || rdn.tag != TAG_SET) return false;
  if (!read_tlv(buf, rdn.val_off + rdn.val_len, rdn.val_off, atv) || atv.tag != TAG_SEQ) return false;
  if (!read_tlv(buf, atv.val_off + atv.val_len, atv.val_off, oid) || oid.tag != TAG_OID) return false;
  if (oid.val_len != sizeof(OID_CN) || std::memcmp(buf + oid.val_off, OID_CN, sizeof(OID_CN)) != 0) return false;
  if (!read_tlv(buf, atv.val_off + atv.val_len, oid.start + oid.total_len, val)) return false;
  const size_t c = val.val_len < cap - 1u ? val.val_len : cap - 1u;
  if (c > 0u) std::memcpy(dst, buf + val.val_off, c);
  dst[c] = '\0';
  return dst[0] != '\0';
}

bool is_revoked(const bvm_x509_crl_t& crl, uint64_t serial) {
  for (size_t i = 0; i < crl.revoked_count; ++i) {
    if (crl.revoked_serials[i] == serial) return true;
  }
  return false;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_x509_build_crl(const char* issuer_cn,
                                   uint64_t this_update_unix, uint64_t next_update_unix,
                                   const uint64_t* serials, size_t serial_count,
                                   const uint8_t issuer_ed_sk[64],
                                   uint8_t* out_der, size_t out_cap, size_t* out_len) {
  if (!issuer_cn || !issuer_ed_sk || !out_der || !out_len ||
      serial_count > BVM_X509_MAX_CRL_REVOKED || (serial_count > 0u && !serials)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::vector<uint8_t> tbs, rev_list;
  const uint8_t v1 = 1u;
  write_tlv(tbs, TAG_INT, &v1, 1u);
  write_alg_ed25519(tbs);
  write_name_cn(tbs, issuer_cn);
  write_gentime(tbs, this_update_unix);
  write_gentime(tbs, next_update_unix);
  for (size_t i = 0; i < serial_count; ++i) {
    std::vector<uint8_t> entry;
    write_u64_int(entry, serials[i]);
    write_gentime(entry, this_update_unix);
    write_tlv(rev_list, TAG_SEQ, entry.data(), entry.size());
  }
  if (!rev_list.empty()) write_tlv(tbs, TAG_SEQ, rev_list.data(), rev_list.size());
  std::vector<uint8_t> tbs_tlv, body, crl;
  write_tlv(tbs_tlv, TAG_SEQ, tbs.data(), tbs.size());
  uint8_t sig[64]{};
  if (bvm_ed25519_sign(tbs_tlv.data(), tbs_tlv.size(), issuer_ed_sk, sig) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  body.insert(body.end(), tbs_tlv.begin(), tbs_tlv.end());
  write_alg_ed25519(body);
  write_bitstr(body, sig, 64u);
  write_tlv(crl, TAG_SEQ, body.data(), body.size());
  if (crl.size() > out_cap || crl.size() > BVM_X509_MAX_DER_BYTES) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memcpy(out_der, crl.data(), crl.size());
  *out_len = crl.size();
  return BVM_OK;
}

BVM_API int32_t bvm_x509_verify_crl(const uint8_t* der, size_t der_len,
                                    const uint8_t issuer_pk[32], bvm_x509_crl_t* out) {
  if (!der || !issuer_pk || !out || der_len == 0u || der_len > BVM_X509_MAX_DER_BYTES) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  Tlv root{}, tbs{}, alg{}, sigb{};
  if (!read_tlv(der, der_len, 0u, root) || root.tag != TAG_SEQ || root.total_len != der_len) return BVM_ERR_AUTH_FAIL;
  const size_t rend = root.val_off + root.val_len;
  if (!read_tlv(der, rend, root.val_off, tbs) || tbs.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
  if (!read_tlv(der, rend, tbs.start + tbs.total_len, alg) || alg.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
  if (!read_tlv(der, rend, alg.start + alg.total_len, sigb) || sigb.tag != TAG_BITSTR ||
      sigb.val_len != 65u || der[sigb.val_off] != 0u || sigb.start + sigb.total_len != rend) return BVM_ERR_AUTH_FAIL;
  out->tbs_offset = tbs.start; out->tbs_len = tbs.total_len;
  std::memcpy(out->sig, der + sigb.val_off + 1u, 64u);
  if (bvm_ed25519_verify(der + tbs.start, tbs.total_len, issuer_pk, out->sig) != BVM_OK) return BVM_ERR_AUTH_FAIL;

  const size_t tend = tbs.val_off + tbs.val_len;
  size_t p = tbs.val_off;
  Tlv ver{}, talg{}, iss{}, tu{}, nu{};
  if (!read_tlv(der, tend, p, ver) || ver.tag != TAG_INT) return BVM_ERR_AUTH_FAIL;
  p += ver.total_len;
  if (!read_tlv(der, tend, p, talg) || talg.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
  p += talg.total_len;
  if (!read_tlv(der, tend, p, iss) || !read_cn(der, tend, iss, out->issuer_cn, sizeof(out->issuer_cn))) return BVM_ERR_AUTH_FAIL;
  p += iss.total_len;
  if (!read_tlv(der, tend, p, tu) || !read_time(tu.tag, der + tu.val_off, tu.val_len, out->this_update_unix)) return BVM_ERR_AUTH_FAIL;
  p += tu.total_len;
  if (!read_tlv(der, tend, p, nu) || !read_time(nu.tag, der + nu.val_off, nu.val_len, out->next_update_unix)) return BVM_ERR_AUTH_FAIL;
  p += nu.total_len;
  if (p < tend) {
    Tlv rseq{};
    if (!read_tlv(der, tend, p, rseq) || rseq.tag != TAG_SEQ || rseq.start + rseq.total_len != tend) return BVM_ERR_AUTH_FAIL;
    size_t rp = rseq.val_off;
    const size_t rlim = rseq.val_off + rseq.val_len;
    while (rp < rlim) {
      if (out->revoked_count >= BVM_X509_MAX_CRL_REVOKED) return BVM_ERR_AUTH_FAIL;
      Tlv entry{}, ser{};
      if (!read_tlv(der, rlim, rp, entry) || entry.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
      if (!read_tlv(der, entry.val_off + entry.val_len, entry.val_off, ser) || ser.tag != TAG_INT) return BVM_ERR_AUTH_FAIL;
      uint64_t sn = 0;
      if (!read_u64_int(der + ser.val_off, ser.val_len, sn)) return BVM_ERR_AUTH_FAIL;
      out->revoked_serials[out->revoked_count++] = sn;
      rp += entry.total_len;
    }
  }
  return BVM_OK;
}

BVM_API int32_t bvm_x509_verify_chain(const uint8_t* const* chain_der,
                                      const size_t* chain_lens, size_t chain_count,
                                      const uint8_t* root_ca_der, size_t root_ca_len,
                                      const uint8_t* crl_der, size_t crl_len,
                                      uint64_t now_unix_s, bvm_x509_cert_t* out_leaf) {
  if (!chain_der || !chain_lens || chain_count == 0u || chain_count > 8u || !root_ca_der || root_ca_len == 0u) {
    return BVM_ERR_INVALID_ARG;
  }
  bvm_x509_cert_t root{};
  if (bvm_x509_parse_der(root_ca_der, root_ca_len, &root) != BVM_OK) return BVM_ERR_AUTH_FAIL;
  if (!root.is_ca || now_unix_s < root.not_before_unix || now_unix_s > root.not_after_unix) return BVM_ERR_AUTH_FAIL;
  if (bvm_ed25519_verify(root_ca_der + root.tbs_offset, root.tbs_len, root.ed25519_pk, root.sig) != BVM_OK) {
    return BVM_ERR_AUTH_FAIL;
  }
  std::vector<bvm_x509_cert_t> chain(chain_count);
  for (size_t i = 0; i < chain_count; ++i) {
    if (!chain_der[i] || chain_lens[i] == 0u) return BVM_ERR_INVALID_ARG;
    if (bvm_x509_parse_der(chain_der[i], chain_lens[i], &chain[i]) != BVM_OK) return BVM_ERR_AUTH_FAIL;
    if (now_unix_s < chain[i].not_before_unix || now_unix_s > chain[i].not_after_unix) return BVM_ERR_AUTH_FAIL;
  }
  for (size_t i = 0; i < chain_count; ++i) {
    const bvm_x509_cert_t& issuer = (i + 1u < chain_count) ? chain[i + 1u] : root;
    if (!issuer.is_ca) return BVM_ERR_AUTH_FAIL;
    if (std::strcmp(chain[i].issuer_cn, issuer.subject_cn) != 0) return BVM_ERR_AUTH_FAIL;
    if (bvm_ed25519_verify(chain_der[i] + chain[i].tbs_offset, chain[i].tbs_len, issuer.ed25519_pk, chain[i].sig) != BVM_OK) {
      return BVM_ERR_AUTH_FAIL;
    }
    if (issuer.has_path_len && i > static_cast<size_t>(issuer.path_len)) return BVM_ERR_AUTH_FAIL;
  }
  if (crl_der != nullptr && crl_len > 0u) {
    bvm_x509_crl_t crl{};
    bool crl_ok = false;
    for (size_t i = 0; i <= chain_count; ++i) {
      const bvm_x509_cert_t& ca = (i == chain_count) ? root : chain[i];
      if (!ca.is_ca) continue;
      if (bvm_x509_verify_crl(crl_der, crl_len, ca.ed25519_pk, &crl) == BVM_OK &&
          std::strcmp(crl.issuer_cn, ca.subject_cn) == 0) {
        crl_ok = true;
        break;
      }
    }
    if (!crl_ok) return BVM_ERR_AUTH_FAIL;
    for (size_t i = 0; i < chain_count; ++i) {
      if (std::strcmp(chain[i].issuer_cn, crl.issuer_cn) == 0 && is_revoked(crl, chain[i].serial)) {
        return BVM_ERR_REVOKED;
      }
    }
  }
  if (out_leaf != nullptr) *out_leaf = chain[0];
  return BVM_OK;
}

BVM_API int32_t bvm_auth_verify_spiffe_x509(const uint8_t* const* chain_der,
                                            const size_t* chain_lens, size_t chain_count,
                                            const uint8_t* root_ca_der, size_t root_ca_len,
                                            const uint8_t* crl_der, size_t crl_len,
                                            uint64_t now_unix_s, const char* expected_domain,
                                            char* out_spiffe_uri, size_t uri_cap) {
  bvm_x509_cert_t leaf{};
  const int32_t rc = bvm_x509_verify_chain(chain_der, chain_lens, chain_count,
                                           root_ca_der, root_ca_len, crl_der, crl_len,
                                           now_unix_s, &leaf);
  if (rc != BVM_OK) return rc;
  return bvm_x509_extract_spiffe(&leaf, expected_domain, out_spiffe_uri, uri_cap);
}

BVM_API int32_t bvm_tls13_verify_peer_x509(bvm_tls13_conn_t* conn,
                                           const uint8_t* const* chain_der,
                                           const size_t* chain_lens, size_t chain_count,
                                           const uint8_t* root_ca_der, size_t root_ca_len,
                                           const uint8_t* crl_der, size_t crl_len,
                                           uint64_t now_unix_s, const char* expected_spiffe_domain,
                                           char* out_spiffe_uri, size_t uri_cap) {
  if (!conn) return BVM_ERR_INVALID_ARG;
  bvm_x509_cert_t leaf{};
  const int32_t rc = bvm_x509_verify_chain(chain_der, chain_lens, chain_count,
                                           root_ca_der, root_ca_len, crl_der, crl_len,
                                           now_unix_s, &leaf);
  if (rc != BVM_OK) return rc;
  if (expected_spiffe_domain != nullptr && expected_spiffe_domain[0] != '\0' && out_spiffe_uri != nullptr) {
    const int32_t sr = bvm_x509_extract_spiffe(&leaf, expected_spiffe_domain, out_spiffe_uri, uri_cap);
    if (sr != BVM_OK) return sr;
  }
  return bvm_tls13_pin_peer_key(conn, leaf.ed25519_pk);
}

}  // extern "C"
