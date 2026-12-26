#ifndef BVM_AUTH_H
#define BVM_AUTH_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_AUTH_ALG_NONE   0u
#define BVM_AUTH_ALG_HS256  1u
#define BVM_AUTH_ALG_EDDSA  2u

typedef struct bvm_auth_policy_s {
  uint32_t pinned_alg;          /* BVM_AUTH_ALG_HS256 or BVM_AUTH_ALG_EDDSA (never NONE) */
  const uint8_t* verify_key;    /* 32B Ed25519 pubkey (EdDSA) or HMAC secret (HS256) */
  size_t verify_key_len;
  const char* expected_iss;     /* Optional required issuer */
  const char* expected_aud;     /* Optional required audience */
  const char* const* revoked_kids;
  size_t revoked_kid_count;
  uint64_t now_unix_s;
  uint64_t clock_skew_s;
} bvm_auth_policy_t;

typedef struct bvm_auth_claims_s {
  char sub[128];
  char iss[128];
  char aud[128];
  char kid[64];
  char tenant_id[64];
  char spiffe_id[192];
  uint64_t exp;
  uint64_t nbf;
  uint32_t role_mask;
  uint32_t clearance_level;
} bvm_auth_claims_t;

/* Strict JWT verifier with mandatory algorithm pinning and KRL check. */
BVM_API int32_t bvm_jwt_verify(const char* token, size_t len,
                               const bvm_auth_policy_t* policy,
                               bvm_auth_claims_t* out_claims);

/* Canonical SPIFFE URI validator: spiffe://<trust-domain>/<path>. */
BVM_API int32_t bvm_spiffe_validate(const char* uri, size_t len,
                                    const char* expected_domain,
                                    char* out_domain, size_t domain_cap,
                                    char* out_path, size_t path_cap);

/* Resolve ABAC attributes from verified claims + SPIFFE path. */
BVM_API int32_t bvm_abac_resolve(const bvm_auth_claims_t* claims,
                                 uint32_t required_role_bit,
                                 uint32_t required_clearance,
                                 int* out_allowed);

#ifdef __cplusplus
}
#endif

#endif /* BVM_AUTH_H */
