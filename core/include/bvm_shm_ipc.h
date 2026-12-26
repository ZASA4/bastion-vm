#ifndef BVM_SHM_IPC_H
#define BVM_SHM_IPC_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_SHM_MAX_MSG_BYTES 240u
#define BVM_SHM_RING_SLOTS    1024u  /* Must be power of 2 */

typedef struct bvm_shm_envelope_s {
  uint64_t seq;
  uint32_t crc32;
  uint16_t len;
  uint16_t kind;
  uint8_t payload[BVM_SHM_MAX_MSG_BYTES];
} bvm_shm_envelope_t;

typedef struct bvm_shm_ring bvm_shm_ring_t;

/* Create cache-line-padded lock-free SPSC shared-memory ring buffer via mmap. */
BVM_API bvm_shm_ring_t* bvm_shm_ring_create(size_t capacity_pow2);
BVM_API void bvm_shm_ring_destroy(bvm_shm_ring_t* r);

/* Zero-alloc lock-free push (returns BVM_ERR_QUEUE_FULL on backpressure). */
BVM_API int32_t bvm_shm_ring_push(bvm_shm_ring_t* r, const bvm_shm_envelope_t* env);

/* Zero-alloc lock-free pop (returns BVM_ERR_NOT_FOUND when empty). */
BVM_API int32_t bvm_shm_ring_pop(bvm_shm_ring_t* r, bvm_shm_envelope_t* out_env);

BVM_API size_t bvm_shm_ring_size(const bvm_shm_ring_t* r);
BVM_API uint32_t bvm_shm_crc32(const uint8_t* data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* BVM_SHM_IPC_H */
