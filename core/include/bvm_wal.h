#ifndef BVM_WAL_H
#define BVM_WAL_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_RFC6962_MAX_PROOF 64u

typedef struct bvm_rfc6962_proof {
  uint64_t first_size;
  uint64_t second_size;
  uint32_t node_count;
  uint8_t nodes[BVM_RFC6962_MAX_PROOF][32];
} bvm_rfc6962_proof_t;

typedef struct bvm_regulator_bundle {
  uint64_t first_size;
  uint64_t second_size;
  uint8_t first_root[32];
  uint8_t second_root[32];
  bvm_rfc6962_proof_t consistency;
  uint8_t signer_pk[32];
  uint8_t signature[64];
} bvm_regulator_bundle_t;

typedef struct bvm_wal_stats {
  uint64_t recovered_count;
  uint64_t truncated_tail_bytes;
  uint8_t head_chain_hash[32];
  uint8_t merkle_root[32];
} bvm_wal_stats_t;

typedef struct bvm_wal bvm_wal_t;

BVM_API int32_t bvm_rfc6962_leaf_hash(const uint8_t* data, size_t len, uint8_t out[32]);
BVM_API int32_t bvm_rfc6962_node_hash(const uint8_t left[32], const uint8_t right[32], uint8_t out[32]);
BVM_API int32_t bvm_merkle_root_rfc6962(const uint8_t* leaves_32, uint64_t count, uint8_t out_root[32]);

BVM_API int32_t bvm_merkle_prove_consistency(const uint8_t* leaves_32,
                                             uint64_t first_size,
                                             uint64_t second_size,
                                             bvm_rfc6962_proof_t* out_proof);

BVM_API int32_t bvm_merkle_verify_consistency(const uint8_t first_root[32],
                                              const uint8_t second_root[32],
                                              const bvm_rfc6962_proof_t* proof);

BVM_API bvm_wal_t* bvm_wal_open(const char* path, const uint8_t master_key[32]);
BVM_API void bvm_wal_close(bvm_wal_t* wal);

BVM_API int32_t bvm_wal_append(bvm_wal_t* wal, const uint8_t* payload, size_t len,
                               uint64_t* out_seq, uint8_t out_root[32]);

BVM_API int32_t bvm_wal_recover(bvm_wal_t* wal, bvm_wal_stats_t* out_stats);
BVM_API uint64_t bvm_wal_count(const bvm_wal_t* wal);
BVM_API int32_t bvm_wal_root_at(const bvm_wal_t* wal, uint64_t size, uint8_t out_root[32]);

BVM_API int32_t bvm_wal_export_bundle(const bvm_wal_t* wal,
                                      uint64_t first_size,
                                      uint64_t second_size,
                                      const uint8_t signer_sk[64],
                                      bvm_regulator_bundle_t* out_bundle);

BVM_API int32_t bvm_wal_verify_bundle(const bvm_regulator_bundle_t* bundle,
                                      const uint8_t trusted_pk[32]);

#ifdef __cplusplus
}
#endif

#endif /* BVM_WAL_H */
