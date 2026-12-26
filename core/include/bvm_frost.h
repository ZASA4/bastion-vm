#ifndef BVM_FROST_H
#define BVM_FROST_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_FROST_MAX_N 16u

/* Feldman VSS commitment to a degree-(t-1) polynomial over Curve25519. */
typedef struct bvm_frost_vss_commit_s {
  uint8_t dealer_id;             /* 1..n */
  uint8_t threshold;             /* t */
  uint8_t commits[BVM_FROST_MAX_N][32];
} bvm_frost_vss_commit_t;

typedef struct bvm_frost_share_s {
  uint8_t dealer_id;             /* 1..n */
  uint8_t receiver_id;           /* 1..n */
  uint8_t scalar[32];            /* f_dealer(receiver_id) mod L */
} bvm_frost_share_t;

/* Per-participant threshold key package (group private key NEVER exists). */
typedef struct bvm_frost_keypkg_s {
  uint8_t id;                    /* 1..n */
  uint8_t threshold;             /* t */
  uint8_t num_participants;      /* n */
  uint8_t secret_share[32];      /* s_i = sum_j f_j(i) mod L */
  uint8_t verify_share[32];      /* Y_i = s_i * B */
  uint8_t group_pk[32];          /* Y = sum_j C_{j,0} */
  uint8_t all_verify_shares[BVM_FROST_MAX_N][32]; /* indexed by id-1 */
} bvm_frost_keypkg_t;

typedef struct bvm_frost_nonce_commit_s {
  uint8_t id;                    /* 1..n */
  uint8_t hide_point[32];        /* D_i = d_i * B */
  uint8_t bind_point[32];        /* E_i = e_i * B */
} bvm_frost_nonce_commit_t;

typedef struct bvm_frost_nonce_secret_s {
  uint8_t id;
  uint8_t d[32];
  uint8_t e[32];
} bvm_frost_nonce_secret_t;

typedef struct bvm_frost_sig_share_s {
  uint8_t id;
  uint8_t z[32];
} bvm_frost_sig_share_t;

/* DKG Round 1: dealer generates random polynomial f_i(x), Feldman commitments & shares. */
BVM_API int32_t bvm_frost_dkg_deal(uint8_t dealer_id, uint8_t t, uint8_t n,
                                   const uint8_t seed[32],
                                   bvm_frost_vss_commit_t* out_commit,
                                   bvm_frost_share_t* out_shares);

/* DKG Round 2: verify received share against dealer's Feldman VSS commitment. */
BVM_API int32_t bvm_frost_dkg_verify_share(const bvm_frost_share_t* share,
                                           const bvm_frost_vss_commit_t* commit);

/* DKG Finalize: combine n verified shares & n commitments into participant key package. */
BVM_API int32_t bvm_frost_dkg_finalize(uint8_t my_id, uint8_t t, uint8_t n,
                                       const bvm_frost_share_t* shares_for_me,
                                       const bvm_frost_vss_commit_t* all_commits,
                                       bvm_frost_keypkg_t* out_pkg);

/* Signing Round 1: generate fresh hiding & binding nonce commitment pair. */
BVM_API int32_t bvm_frost_commit(const bvm_frost_keypkg_t* pkg,
                                 const uint8_t rng_seed[32],
                                 bvm_frost_nonce_secret_t* out_secret,
                                 bvm_frost_nonce_commit_t* out_commit);

/* Signing Round 2: produce partial signature share z_i for message. */
BVM_API int32_t bvm_frost_sign_share(const bvm_frost_keypkg_t* pkg,
                                     const bvm_frost_nonce_secret_t* nonce,
                                     const bvm_frost_nonce_commit_t* commit_list,
                                     size_t commit_count,
                                     const uint8_t* msg, size_t msg_len,
                                     bvm_frost_sig_share_t* out_share);

/* Verify a single partial signature share against participant's public share Y_i. */
BVM_API int32_t bvm_frost_verify_sig_share(const bvm_frost_keypkg_t* any_pkg,
                                           const bvm_frost_sig_share_t* sig_share,
                                           const bvm_frost_nonce_commit_t* commit_list,
                                           size_t commit_count,
                                           const uint8_t* msg, size_t msg_len);

/* Aggregate t verified partial shares into a standard 64-byte RFC 8032 Ed25519 signature.
 * On invalid share, sets *out_blamed_id to the offending participant id (1..n). */
BVM_API int32_t bvm_frost_aggregate(const bvm_frost_keypkg_t* any_pkg,
                                    const bvm_frost_nonce_commit_t* commit_list,
                                    const bvm_frost_sig_share_t* sig_shares,
                                    size_t count,
                                    const uint8_t* msg, size_t msg_len,
                                    uint8_t out_sig[64],
                                    uint8_t* out_blamed_id);

#ifdef __cplusplus
}
#endif

#endif /* BVM_FROST_H */
