#ifndef BVM_HITL_H
#define BVM_HITL_H

#include "bvm_abi.h"
#include "bvm_mldsa.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_HITL_PENDING   0u
#define BVM_HITL_APPROVED  1u
#define BVM_HITL_REJECTED  2u
#define BVM_HITL_EXPIRED   3u
#define BVM_HITL_EXECUTED  4u

typedef struct bvm_hitl_queue bvm_hitl_queue_t;

BVM_API bvm_hitl_queue_t* bvm_hitl_create(uint32_t threshold_m);
BVM_API void bvm_hitl_destroy(bvm_hitl_queue_t* q);

/* Register an authorized human approver (Ed25519 pk; optional ML-DSA-65 pk for hybrid). */
BVM_API int32_t bvm_hitl_add_approver(bvm_hitl_queue_t* q, const char* approver_id,
                                      const uint8_t ed_pk[32],
                                      const uint8_t pq_pk[BVM_MLDSA65_PK_BYTES]);

/* Submit a pending action requiring M-of-N human sign-off. */
BVM_API int32_t bvm_hitl_submit(bvm_hitl_queue_t* q, uint64_t action_id,
                                const uint8_t action_hash[32],
                                uint64_t expires_at_s);

/* Submit an async approval vote (Ed25519 or Hybrid Ed25519+ML-DSA-65). */
BVM_API int32_t bvm_hitl_approve(bvm_hitl_queue_t* q, uint64_t action_id,
                                 const char* approver_id,
                                 const uint8_t ed_sig[64],
                                 const uint8_t pq_sig[BVM_MLDSA65_SIG_BYTES],
                                 uint64_t now_s);

BVM_API int32_t bvm_hitl_reject(bvm_hitl_queue_t* q, uint64_t action_id, const char* approver_id);

/* Atomically consume an APPROVED action exactly once (anti-replay lock). */
BVM_API int32_t bvm_hitl_consume(bvm_hitl_queue_t* q, uint64_t action_id, uint64_t now_s);

BVM_API uint8_t bvm_hitl_state(const bvm_hitl_queue_t* q, uint64_t action_id);
BVM_API uint32_t bvm_hitl_approval_count(const bvm_hitl_queue_t* q, uint64_t action_id);

#ifdef __cplusplus
}
#endif

#endif /* BVM_HITL_H */
