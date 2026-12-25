#ifndef BVM_ARENA_H
#define BVM_ARENA_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_arena {
  uint8_t* base;
  size_t capacity;
  size_t offset;
  size_t peak_used;
} bvm_arena_t;

BVM_API int32_t bvm_arena_init(bvm_arena_t* arena, uint8_t* backing, size_t capacity);
BVM_API void* bvm_arena_alloc(bvm_arena_t* arena, size_t size, size_t alignment);
BVM_API void bvm_arena_reset(bvm_arena_t* arena);
BVM_API size_t bvm_arena_used(const bvm_arena_t* arena);

#ifdef __cplusplus
}
#endif

#endif /* BVM_ARENA_H */
