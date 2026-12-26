#include "bvm_shm_ipc.h"

#include <atomic>
#include <cstring>
#include <new>
#include <sys/mman.h>

namespace {

size_t next_pow2(size_t n) {
  if (n < 16u) return 16u;
  --n;
  n |= n >> 1; n |= n >> 2; n |= n >> 4;
  n |= n >> 8; n |= n >> 16; n |= n >> 32;
  return n + 1u;
}

uint32_t crc32_ieee(const uint8_t* data, size_t len) {
  uint32_t crc = 0xffffffffu;
  for (size_t i = 0; i < len; ++i) {
    crc ^= data[i];
    for (int b = 0; b < 8; ++b) {
      const uint32_t mask = 0u - (crc & 1u);
      crc = (crc >> 1) ^ (0xedb88320u & mask);
    }
  }
  return ~crc;
}

struct alignas(64) RingHeader {
  alignas(64) std::atomic<size_t> head{0};  // producer writes
  alignas(64) std::atomic<size_t> tail{0};  // consumer writes
  alignas(64) size_t capacity = 0;
  size_t mask = 0;
};

}  // namespace

struct bvm_shm_ring {
  void* mapping = nullptr;
  size_t map_len = 0;
  RingHeader* hdr = nullptr;
  bvm_shm_envelope_t* slots = nullptr;
};

extern "C" {

BVM_API uint32_t bvm_shm_crc32(const uint8_t* data, size_t len) {
  if (len == 0 || !data) return 0u;
  return crc32_ieee(data, len);
}

BVM_API bvm_shm_ring_t* bvm_shm_ring_create(size_t capacity_pow2) {
  const size_t cap = next_pow2(capacity_pow2 > 0 ? capacity_pow2 : BVM_SHM_RING_SLOTS);
  if (cap > (1u << 16)) return nullptr;
  const size_t total = sizeof(RingHeader) + cap * sizeof(bvm_shm_envelope_t);
  void* mem = ::mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return nullptr;
  auto* hdr = new (mem) RingHeader();
  hdr->capacity = cap;
  hdr->mask = cap - 1u;
  auto* r = new bvm_shm_ring();
  r->mapping = mem;
  r->map_len = total;
  r->hdr = hdr;
  r->slots = reinterpret_cast<bvm_shm_envelope_t*>(static_cast<uint8_t*>(mem) + sizeof(RingHeader));
  return r;
}

BVM_API void bvm_shm_ring_destroy(bvm_shm_ring_t* r) {
  if (!r) return;
  if (r->mapping && r->map_len > 0) ::munmap(r->mapping, r->map_len);
  delete r;
}

BVM_API int32_t bvm_shm_ring_push(bvm_shm_ring_t* r, const bvm_shm_envelope_t* env) {
  if (!r || !env || env->len > BVM_SHM_MAX_MSG_BYTES) return BVM_ERR_INVALID_ARG;
  const size_t h = r->hdr->head.load(std::memory_order_relaxed);
  const size_t t = r->hdr->tail.load(std::memory_order_acquire);
  if ((h - t) >= r->hdr->capacity) return BVM_ERR_QUEUE_FULL;
  r->slots[h & r->hdr->mask] = *env;
  r->hdr->head.store(h + 1u, std::memory_order_release);
  return BVM_OK;
}

BVM_API int32_t bvm_shm_ring_pop(bvm_shm_ring_t* r, bvm_shm_envelope_t* out_env) {
  if (!r || !out_env) return BVM_ERR_INVALID_ARG;
  const size_t t = r->hdr->tail.load(std::memory_order_relaxed);
  const size_t h = r->hdr->head.load(std::memory_order_acquire);
  if (t == h) return BVM_ERR_NOT_FOUND;
  *out_env = r->slots[t & r->hdr->mask];
  r->hdr->tail.store(t + 1u, std::memory_order_release);
  return BVM_OK;
}

BVM_API size_t bvm_shm_ring_size(const bvm_shm_ring_t* r) {
  if (!r) return 0;
  const size_t h = r->hdr->head.load(std::memory_order_acquire);
  const size_t t = r->hdr->tail.load(std::memory_order_acquire);
  return h - t;
}

}  // extern "C"
