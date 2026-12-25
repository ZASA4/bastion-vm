#ifndef BVM_LEDGER_H
#define BVM_LEDGER_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_MERKLE_MAX_DEPTH 20u

typedef struct bvm_ledger bvm_ledger_t;

typedef struct bvm_ledger_receipt {
  uint64_t entry_count;
  uint8_t merkle_root[32];
  uint8_t head_chain_hash[32];
  uint8_t signer_pk[32];
  uint8_t signature[64];
} bvm_ledger_receipt_t;

typedef struct bvm_merkle_proof {
  uint32_t leaf_index;
  uint32_t depth;
  uint8_t leaf_hash[32];
  uint8_t siblings[BVM_MERKLE_MAX_DEPTH][32];
  uint8_t is_right[BVM_MERKLE_MAX_DEPTH];
} bvm_merkle_proof_t;

typedef struct bvm_ledger_entry_info {
  uint64_t seq;
  uint64_t timestamp;
  uint8_t verdict;
  uint8_t reserved[7];
  char tenant[32];
  char tool[32];
  uint8_t chain_hash[32];
} bvm_ledger_entry_info_t;

BVM_API bvm_ledger_t* bvm_ledger_create(const uint8_t signer_sk[64]);
BVM_API void bvm_ledger_destroy(bvm_ledger_t* ledger);

BVM_API int32_t bvm_ledger_append(bvm_ledger_t* ledger,
                                  uint64_t timestamp,
                                  uint8_t verdict,
                                  const char* tenant,
                                  const char* tool,
                                  const uint8_t* confidential_data,
                                  size_t confidential_len,
                                  bvm_ledger_receipt_t* out_receipt);

BVM_API uint64_t bvm_ledger_count(const bvm_ledger_t* ledger);

BVM_API int32_t bvm_ledger_get_entry(const bvm_ledger_t* ledger,
                                     uint64_t idx,
                                     bvm_ledger_entry_info_t* out_info);

BVM_API int32_t bvm_ledger_get_receipt(const bvm_ledger_t* ledger,
                                       bvm_ledger_receipt_t* out_receipt);

BVM_API int32_t bvm_ledger_prove_verdict(const bvm_ledger_t* ledger,
                                         uint64_t entry_idx,
                                         bvm_merkle_proof_t* out_proof);

BVM_API int32_t bvm_ledger_verify_proof(const bvm_merkle_proof_t* proof,
                                        const uint8_t expected_root[32]);

BVM_API int32_t bvm_ledger_verify_receipt(const bvm_ledger_receipt_t* receipt,
                                          const uint8_t trusted_pk[32]);

BVM_API int32_t bvm_ledger_verify_all(const bvm_ledger_t* ledger,
                                      const uint8_t trusted_pk[32]);

#ifdef __cplusplus
}
#endif

#endif /* BVM_LEDGER_H */
