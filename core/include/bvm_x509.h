#ifndef BVM_X509_H
#define BVM_X509_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_X509_MAX_DER_BYTES   4096u
#define BVM_X509_MAX_CRL_REVOKED 64u
#define BVM_X509_CN_CAP          96u
#define BVM_X509_SPIFFE_CAP      192u

typedef struct bvm_x509_cert_s {
  uint64_t serial;
  uint8_t version;           /* 3 for X.509 v3 */
  uint8_t is_ca;             /* 1 if BasicConstraints CA:TRUE */
  uint8_t has_path_len;      /* 1 if pathLenConstraint present */
  uint8_t path_len;          /* max intermediate CA depth below this cert */
  uint64_t not_before_unix;  /* inclusive UTC epoch seconds */
  uint64_t not_after_unix;   /* inclusive UTC epoch seconds */
  char issuer_cn[BVM_X509_CN_CAP];
  char subject_cn[BVM_X509_CN_CAP];
  char spiffe_uri[BVM_X509_SPIFFE_CAP]; /* from SAN URI (OID 2.5.29.17) */
  uint8_t ed25519_pk[32];
  size_t tbs_offset;
  size_t tbs_len;
  uint8_t sig[64];
} bvm_x509_cert_t;

typedef struct bvm_x509_crl_s {
  char issuer_cn[BVM_X509_CN_CAP];
  uint64_t this_update_unix;
  uint64_t next_update_unix;
  uint64_t revoked_serials[BVM_X509_MAX_CRL_REVOKED];
  size_t revoked_count;
  size_t tbs_offset;
  size_t tbs_len;
  uint8_t sig[64];
} bvm_x509_crl_t;

typedef struct bvm_x509_cert_params_s {
  uint64_t serial;
  uint8_t is_ca;
  uint8_t has_path_len;
  uint8_t path_len;
  uint64_t not_before_unix;
  uint64_t not_after_unix;
  const char* issuer_cn;
  const char* subject_cn;
  const char* spiffe_uri;    /* optional spiffe://<domain>/<workload> */
  uint8_t subject_ed_pk[32];
  uint8_t issuer_ed_sk[64];
} bvm_x509_cert_params_t;

/* Build canonical DER-encoded RFC 5280 X.509 v3 cert signed with Ed25519 (OID 1.3.101.112). */
BVM_API int32_t bvm_x509_build_cert(const bvm_x509_cert_params_t* params,
                                    uint8_t* out_der, size_t out_cap, size_t* out_len);

/* Strict canonical DER X.509 v3 parser (rejects BER non-minimal/indefinite lengths & trailing bytes). */
BVM_API int32_t bvm_x509_parse_der(const uint8_t* der, size_t der_len,
                                   bvm_x509_cert_t* out_cert);

/* Build signed DER CRL (OID 1.3.101.112) revoking up to BVM_X509_MAX_CRL_REVOKED serials. */
BVM_API int32_t bvm_x509_build_crl(const char* issuer_cn,
                                   uint64_t this_update_unix, uint64_t next_update_unix,
                                   const uint64_t* serials, size_t serial_count,
                                   const uint8_t issuer_ed_sk[64],
                                   uint8_t* out_der, size_t out_cap, size_t* out_len);

/* Strict DER CRL parser + Ed25519 signature check against issuer_pk. */
BVM_API int32_t bvm_x509_verify_crl(const uint8_t* crl_der, size_t crl_len,
                                    const uint8_t issuer_pk[32],
                                    bvm_x509_crl_t* out_crl);

/* Verify full chain (chain[0]=leaf, ..., chain[count-1]=root_ca) with CA:TRUE, pathLen,
 * validity window, DN match, Ed25519 signatures, and optional signed CRL revocation check. */
BVM_API int32_t bvm_x509_verify_chain(const uint8_t* const* chain_der,
                                      const size_t* chain_lens, size_t chain_count,
                                      const uint8_t* root_ca_der, size_t root_ca_len,
                                      const uint8_t* crl_der, size_t crl_len,
                                      uint64_t now_unix_s,
                                      bvm_x509_cert_t* out_leaf);

/* Extract and validate SAN URI SPIFFE SVID from a parsed X.509 v3 certificate. */
BVM_API int32_t bvm_x509_extract_spiffe(const bvm_x509_cert_t* cert,
                                        const char* expected_domain,
                                        char* out_uri, size_t uri_cap);

#ifdef __cplusplus
}
#endif

#endif /* BVM_X509_H */
