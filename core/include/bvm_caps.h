#ifndef BVM_CAPS_H
#define BVM_CAPS_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_CAP_MAGIC 0x42434150u
#define BVM_CAP_MAX_CAVEATS 8u

typedef struct bvm_cap_caveat {
  char agent_id[32];
  char allowed_tools[128];
  char path_prefix[96];
  double max_usd;
  uint64_t expiry_epoch;
  uint8_t no_network;
  uint8_t reserved[7];
} bvm_cap_caveat_t;

typedef struct bvm_cap_token {
  uint32_t magic;
  uint32_t caveat_count;
  uint8_t root_mac[32];
  uint8_t root_sig[64];
  uint8_t chain_mac[32];
  bvm_cap_caveat_t caveats[BVM_CAP_MAX_CAVEATS];
} bvm_cap_token_t;

typedef struct bvm_cap_request {
  const char* agent_id;
  const char* tool;
  const char* path;
  double usd_amount;
  uint64_t now_epoch;
  uint8_t uses_network;
} bvm_cap_request_t;

BVM_API int32_t bvm_cap_mint(const bvm_cap_caveat_t* root_caveat,
                             const uint8_t root_key[32],
                             const uint8_t issuer_sk[64],
                             bvm_cap_token_t* out);

BVM_API int32_t bvm_cap_attenuate(const bvm_cap_token_t* parent,
                                  const bvm_cap_caveat_t* next_caveat,
                                  bvm_cap_token_t* out);

BVM_API int32_t bvm_cap_verify(const bvm_cap_token_t* tok,
                               const uint8_t issuer_pk[32],
                               const bvm_cap_request_t* req);

#ifdef __cplusplus
}
#endif

#endif /* BVM_CAPS_H */
