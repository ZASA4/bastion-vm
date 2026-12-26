#include "bvm_x509.h"
#include "bvm_auth.h"
#include "bvm_crypto.h"
#include "crypto/asn1_der.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

using namespace bvm_der;

constexpr uint8_t OID_ED25519[3] = {0x2b, 0x65, 0x70};              // 1.3.101.112
constexpr uint8_t OID_CN[3] = {0x55, 0x04, 0x03};                   // 2.5.4.3
constexpr uint8_t OID_BASIC_CONSTRAINTS[3] = {0x55, 0x1d, 0x13};    // 2.5.29.19
constexpr uint8_t OID_SAN[3] = {0x55, 0x1d, 0x11};                  // 2.5.29.17

bool oid_eq(const uint8_t* p, size_t n, const uint8_t* target, size_t tlen) {
  return n == tlen && std::memcmp(p, target, tlen) == 0;
}

void copy_cstr(char* dst, size_t cap, const uint8_t* src, size_t n) {
  if (cap == 0u) return;
  const size_t c = n < cap - 1u ? n : cap - 1u;
  if (c > 0u && src != nullptr) std::memcpy(dst, src, c);
  dst[c] = '\0';
}

void write_alg_ed25519(std::vector<uint8_t>& out) {
  std::vector<uint8_t> body;
  write_tlv(body, TAG_OID, OID_ED25519, sizeof(OID_ED25519));
  write_tlv(out, TAG_SEQ, body.data(), body.size());
}

void write_name_cn(std::vector<uint8_t>& out, const char* cn) {
  std::vector<uint8_t> atv, rdn, name;
  write_tlv(atv, TAG_OID, OID_CN, sizeof(OID_CN));
  write_tlv(atv, TAG_UTF8STR, reinterpret_cast<const uint8_t*>(cn), std::strlen(cn));
  std::vector<uint8_t> atv_seq;
  write_tlv(atv_seq, TAG_SEQ, atv.data(), atv.size());
  write_tlv(rdn, TAG_SET, atv_seq.data(), atv_seq.size());
  write_tlv(out, TAG_SEQ, rdn.data(), rdn.size());
}

bool read_name_cn(const uint8_t* buf, size_t len, const Tlv& seq, char* out_cn, size_t cn_cap) {
  if (seq.tag != TAG_SEQ || seq.val_off + seq.val_len > len) return false;
  size_t p = seq.val_off;
  const size_t end = seq.val_off + seq.val_len;
  bool found = false;
  while (p < end) {
    Tlv rdn{}, atv{}, oid{}, val{};
    if (!read_tlv(buf, end, p, rdn) || rdn.tag != TAG_SET) return false;
    if (!read_tlv(buf, rdn.val_off + rdn.val_len, rdn.val_off, atv) || atv.tag != TAG_SEQ) return false;
    if (!read_tlv(buf, atv.val_off + atv.val_len, atv.val_off, oid) || oid.tag != TAG_OID) return false;
    if (!read_tlv(buf, atv.val_off + atv.val_len, oid.start + oid.total_len, val)) return false;
    if (oid.start + oid.total_len + val.total_len != atv.val_off + atv.val_len) return false;
    if (oid_eq(buf + oid.val_off, oid.val_len, OID_CN, sizeof(OID_CN))) {
      copy_cstr(out_cn, cn_cap, buf + val.val_off, val.val_len);
      found = true;
    }
    p += rdn.total_len;
  }
  return found && out_cn[0] != '\0';
}

bool parse_extensions(const uint8_t* buf, size_t end, size_t pos, bvm_x509_cert_t& c) {
  Tlv ctx{}, exts{};
  if (!read_tlv(buf, end, pos, ctx) || ctx.tag != TAG_CTX_3) return false;
  if (ctx.start + ctx.total_len != end) return false;
  if (!read_tlv(buf, ctx.val_off + ctx.val_len, ctx.val_off, exts) || exts.tag != TAG_SEQ) return false;
  if (exts.start + exts.total_len != ctx.val_off + ctx.val_len) return false;
  size_t p = exts.val_off;
  const size_t eend = exts.val_off + exts.val_len;
  while (p < eend) {
    Tlv ext{}, oid{}, cur{};
    if (!read_tlv(buf, eend, p, ext) || ext.tag != TAG_SEQ) return false;
    const size_t xend = ext.val_off + ext.val_len;
    if (!read_tlv(buf, xend, ext.val_off, oid) || oid.tag != TAG_OID) return false;
    size_t q = oid.start + oid.total_len;
    if (!read_tlv(buf, xend, q, cur)) return false;
    if (cur.tag == TAG_BOOL) {
      if (cur.val_len != 1u || (buf[cur.val_off] != 0x00u && buf[cur.val_off] != 0xffu)) return false;
      q += cur.total_len;
      if (!read_tlv(buf, xend, q, cur)) return false;
    }
    if (cur.tag != TAG_OCTETSTR || cur.start + cur.total_len != xend) return false;
    const uint8_t* ov = buf + cur.val_off;
    const size_t ol = cur.val_len;
    if (oid_eq(buf + oid.val_off, oid.val_len, OID_BASIC_CONSTRAINTS, sizeof(OID_BASIC_CONSTRAINTS))) {
      Tlv bc{};
      if (!read_tlv(ov, ol, 0u, bc) || bc.tag != TAG_SEQ || bc.total_len != ol) return false;
      size_t bp = bc.val_off;
      const size_t bend = bc.val_off + bc.val_len;
      if (bp < bend) {
        Tlv bca{};
        if (!read_tlv(ov, bend, bp, bca) || bca.tag != TAG_BOOL || bca.val_len != 1u) return false;
        if (ov[bca.val_off] != 0x00u && ov[bca.val_off] != 0xffu) return false;
        c.is_ca = (ov[bca.val_off] == 0xffu) ? 1u : 0u;
        bp += bca.total_len;
      }
      if (bp < bend) {
        Tlv pl{};
        uint64_t plv = 0;
        if (!read_tlv(ov, bend, bp, pl) || pl.tag != TAG_INT || !read_u64_int(ov + pl.val_off, pl.val_len, plv)) return false;
        if (plv > 255u) return false;
        c.has_path_len = 1u;
        c.path_len = static_cast<uint8_t>(plv);
        bp += pl.total_len;
      }
      if (bp != bend) return false;
    } else if (oid_eq(buf + oid.val_off, oid.val_len, OID_SAN, sizeof(OID_SAN))) {
      Tlv san{};
      if (!read_tlv(ov, ol, 0u, san) || san.tag != TAG_SEQ || san.total_len != ol) return false;
      size_t sp = san.val_off;
      const size_t send = san.val_off + san.val_len;
      while (sp < send) {
        Tlv gn{};
        if (!read_tlv(ov, send, sp, gn)) return false;
        if (gn.tag == TAG_URI_6 && c.spiffe_uri[0] == '\0') {
          copy_cstr(c.spiffe_uri, sizeof(c.spiffe_uri), ov + gn.val_off, gn.val_len);
        }
        sp += gn.total_len;
      }
    }
    p += ext.total_len;
  }
  return true;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_x509_build_cert(const bvm_x509_cert_params_t* pr,
                                    uint8_t* out_der, size_t out_cap, size_t* out_len) {
  if (!pr || !pr->issuer_cn || !pr->subject_cn || !out_der || !out_len) return BVM_ERR_INVALID_ARG;
  if (pr->not_after_unix < pr->not_before_unix) return BVM_ERR_INVALID_ARG;
  std::vector<uint8_t> tbs, ver, val, spki, exts;
  const uint8_t v2 = 2u;
  write_tlv(ver, TAG_INT, &v2, 1u);
  write_tlv(tbs, TAG_CTX_0, ver.data(), ver.size());
  write_u64_int(tbs, pr->serial);
  write_alg_ed25519(tbs);
  write_name_cn(tbs, pr->issuer_cn);
  write_gentime(val, pr->not_before_unix);
  write_gentime(val, pr->not_after_unix);
  write_tlv(tbs, TAG_SEQ, val.data(), val.size());
  write_name_cn(tbs, pr->subject_cn);
  write_alg_ed25519(spki);
  write_bitstr(spki, pr->subject_ed_pk, 32u);
  write_tlv(tbs, TAG_SEQ, spki.data(), spki.size());

  // BasicConstraints (critical)
  std::vector<uint8_t> bc_inner, bc_seq, bc_ext;
  write_bool(bc_inner, pr->is_ca != 0u);
  if (pr->is_ca && pr->has_path_len) write_u64_int(bc_inner, pr->path_len);
  write_tlv(bc_seq, TAG_SEQ, bc_inner.data(), bc_inner.size());
  write_tlv(bc_ext, TAG_OID, OID_BASIC_CONSTRAINTS, sizeof(OID_BASIC_CONSTRAINTS));
  write_bool(bc_ext, true);
  write_tlv(bc_ext, TAG_OCTETSTR, bc_seq.data(), bc_seq.size());
  write_tlv(exts, TAG_SEQ, bc_ext.data(), bc_ext.size());

  if (pr->spiffe_uri && pr->spiffe_uri[0] != '\0') {
    std::vector<uint8_t> gn, san_seq, san_ext;
    write_tlv(gn, TAG_URI_6, reinterpret_cast<const uint8_t*>(pr->spiffe_uri), std::strlen(pr->spiffe_uri));
    write_tlv(san_seq, TAG_SEQ, gn.data(), gn.size());
    write_tlv(san_ext, TAG_OID, OID_SAN, sizeof(OID_SAN));
    write_tlv(san_ext, TAG_OCTETSTR, san_seq.data(), san_seq.size());
    write_tlv(exts, TAG_SEQ, san_ext.data(), san_ext.size());
  }
  std::vector<uint8_t> exts_seq;
  write_tlv(exts_seq, TAG_SEQ, exts.data(), exts.size());
  write_tlv(tbs, TAG_CTX_3, exts_seq.data(), exts_seq.size());

  std::vector<uint8_t> tbs_tlv, cert_body, cert;
  write_tlv(tbs_tlv, TAG_SEQ, tbs.data(), tbs.size());
  uint8_t sig[64]{};
  if (bvm_ed25519_sign(tbs_tlv.data(), tbs_tlv.size(), pr->issuer_ed_sk, sig) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  cert_body.insert(cert_body.end(), tbs_tlv.begin(), tbs_tlv.end());
  write_alg_ed25519(cert_body);
  write_bitstr(cert_body, sig, 64u);
  write_tlv(cert, TAG_SEQ, cert_body.data(), cert_body.size());
  if (cert.size() > out_cap || cert.size() > BVM_X509_MAX_DER_BYTES) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memcpy(out_der, cert.data(), cert.size());
  *out_len = cert.size();
  return BVM_OK;
}

BVM_API int32_t bvm_x509_parse_der(const uint8_t* der, size_t der_len, bvm_x509_cert_t* out) {
  if (!der || !out || der_len == 0u || der_len > BVM_X509_MAX_DER_BYTES) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  Tlv root{}, tbs{}, sig_alg{}, sig_bit{};
  if (!read_tlv(der, der_len, 0u, root) || root.tag != TAG_SEQ || root.total_len != der_len) return BVM_ERR_AUTH_FAIL;
  if (!read_tlv(der, root.val_off + root.val_len, root.val_off, tbs) || tbs.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
  if (!read_tlv(der, root.val_off + root.val_len, tbs.start + tbs.total_len, sig_alg) || sig_alg.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
  if (!read_tlv(der, root.val_off + root.val_len, sig_alg.start + sig_alg.total_len, sig_bit) || sig_bit.tag != TAG_BITSTR) return BVM_ERR_AUTH_FAIL;
  if (sig_bit.start + sig_bit.total_len != root.val_off + root.val_len) return BVM_ERR_AUTH_FAIL;
  Tlv aoid{};
  if (!read_tlv(der, sig_alg.val_off + sig_alg.val_len, sig_alg.val_off, aoid) || aoid.tag != TAG_OID ||
      !oid_eq(der + aoid.val_off, aoid.val_len, OID_ED25519, sizeof(OID_ED25519)) ||
      aoid.total_len != sig_alg.val_len) return BVM_ERR_AUTH_FAIL;
  if (sig_bit.val_len != 65u || der[sig_bit.val_off] != 0u) return BVM_ERR_AUTH_FAIL;
  out->tbs_offset = tbs.start; out->tbs_len = tbs.total_len;
  std::memcpy(out->sig, der + sig_bit.val_off + 1u, 64u);

  const size_t tend = tbs.val_off + tbs.val_len;
  size_t p = tbs.val_off;
  Tlv vctx{}, vint{}, ser{}, talg{}, iss{}, val{}, subj{}, spki{};
  if (!read_tlv(der, tend, p, vctx) || vctx.tag != TAG_CTX_0) return BVM_ERR_AUTH_FAIL;
  if (!read_tlv(der, vctx.val_off + vctx.val_len, vctx.val_off, vint) || vint.tag != TAG_INT || vint.val_len != 1u || der[vint.val_off] != 2u) return BVM_ERR_AUTH_FAIL;
  out->version = 3u; p += vctx.total_len;
  if (!read_tlv(der, tend, p, ser) || ser.tag != TAG_INT || !read_u64_int(der + ser.val_off, ser.val_len, out->serial)) return BVM_ERR_AUTH_FAIL;
  p += ser.total_len;
  if (!read_tlv(der, tend, p, talg) || talg.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
  p += talg.total_len;
  if (!read_tlv(der, tend, p, iss) || !read_name_cn(der, tend, iss, out->issuer_cn, sizeof(out->issuer_cn))) return BVM_ERR_AUTH_FAIL;
  p += iss.total_len;
  if (!read_tlv(der, tend, p, val) || val.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
  Tlv nb{}, na{};
  if (!read_tlv(der, val.val_off + val.val_len, val.val_off, nb) || !read_time(nb.tag, der + nb.val_off, nb.val_len, out->not_before_unix)) return BVM_ERR_AUTH_FAIL;
  if (!read_tlv(der, val.val_off + val.val_len, nb.start + nb.total_len, na) || !read_time(na.tag, der + na.val_off, na.val_len, out->not_after_unix)) return BVM_ERR_AUTH_FAIL;
  p += val.total_len;
  if (!read_tlv(der, tend, p, subj) || !read_name_cn(der, tend, subj, out->subject_cn, sizeof(out->subject_cn))) return BVM_ERR_AUTH_FAIL;
  p += subj.total_len;
  if (!read_tlv(der, tend, p, spki) || spki.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
  Tlv sal{}, pkbit{}, pkoid{};
  if (!read_tlv(der, spki.val_off + spki.val_len, spki.val_off, sal) || sal.tag != TAG_SEQ) return BVM_ERR_AUTH_FAIL;
  if (!read_tlv(der, sal.val_off + sal.val_len, sal.val_off, pkoid) || pkoid.tag != TAG_OID ||
      !oid_eq(der + pkoid.val_off, pkoid.val_len, OID_ED25519, sizeof(OID_ED25519))) return BVM_ERR_AUTH_FAIL;
  if (!read_tlv(der, spki.val_off + spki.val_len, sal.start + sal.total_len, pkbit) || pkbit.tag != TAG_BITSTR ||
      pkbit.val_len != 33u || der[pkbit.val_off] != 0u) return BVM_ERR_AUTH_FAIL;
  std::memcpy(out->ed25519_pk, der + pkbit.val_off + 1u, 32u);
  p += spki.total_len;
  if (p < tend && !parse_extensions(der, tend, p, *out)) return BVM_ERR_AUTH_FAIL;
  return BVM_OK;
}

BVM_API int32_t bvm_x509_extract_spiffe(const bvm_x509_cert_t* cert, const char* expected_domain,
                                        char* out_uri, size_t uri_cap) {
  if (!cert || !out_uri || uri_cap == 0u || cert->spiffe_uri[0] == '\0') return BVM_ERR_NOT_FOUND;
  const size_t n = std::strlen(cert->spiffe_uri);
  char dom[64]{}, path[128]{};
  const int32_t rc = bvm_spiffe_validate(cert->spiffe_uri, n, expected_domain, dom, sizeof(dom), path, sizeof(path));
  if (rc != BVM_OK) return rc;
  copy_cstr(out_uri, uri_cap, reinterpret_cast<const uint8_t*>(cert->spiffe_uri), n);
  return BVM_OK;
}

}  // extern "C"
