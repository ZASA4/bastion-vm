#include "bvm_arena.h"

#include <cstring>

extern "C" {

BVM_API int32_t bvm_arena_init(bvm_arena_t* arena, uint8_t* backing, size_t capacity) {
  if (arena == nullptr || (capacity > 0 && backing == nullptr)) return BVM_ERR_INVALID_ARG;
  arena->base = backing;
  arena->capacity = capacity;
  arena->offset = 0;
  arena->peak_used = 0;
  return BVM_OK;
}

BVM_API void* bvm_arena_alloc(bvm_arena_t* arena, size_t size, size_t alignment) {
  if (arena == nullptr || arena->base == nullptr || size == 0) return nullptr;
  const size_t align = alignment == 0 ? 8u : alignment;
  if ((align & (align - 1u)) != 0) return nullptr;
  const size_t mask = align - 1u;
  const size_t aligned = (arena->offset + mask) & ~mask;
  if (aligned > arena->capacity || size > arena->capacity - aligned) return nullptr;
  void* ptr = arena->base + aligned;
  arena->offset = aligned + size;
  if (arena->offset > arena->peak_used) arena->peak_used = arena->offset;
  return ptr;
}

BVM_API void bvm_arena_reset(bvm_arena_t* arena) {
  if (arena == nullptr) return;
  arena->offset = 0;
}

BVM_API size_t bvm_arena_used(const bvm_arena_t* arena) {
  return arena == nullptr ? 0u : arena->offset;
}

}  // extern "C"
