#ifndef BVM_ENCLAVE_MEM_H
#define BVM_ENCLAVE_MEM_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_enclave_buf_s {
  void* ptr;           /* Usable secret pointer inside guarded page */
  size_t len;          /* Requested secret byte length */
  void* mapping;       /* Base of mmap region (including guard pages) */
  size_t map_len;      /* Total mmap size */
  uint64_t canary_lo;  /* Randomized leading canary */
  uint64_t canary_hi;  /* Randomized trailing canary */
  int mlocked;         /* 1 if mlock() pinned pages in physical RAM */
  int dump_protected;  /* 1 if MADV_DONTDUMP / ZERO_WIRED_PAGES applied */
} bvm_enclave_buf_t;

/* Allocate guard-paged, mlock-pinned, dump-protected secret memory. */
BVM_API int32_t bvm_enclave_alloc(size_t len, bvm_enclave_buf_t* out);

/* Verify leading and trailing randomized canaries are intact. */
BVM_API int32_t bvm_enclave_verify(const bvm_enclave_buf_t* buf);

/* Zeroize via bvm_secure_zero(), munlock(), and munmap() all pages. */
BVM_API void bvm_enclave_free(bvm_enclave_buf_t* buf);

#ifdef __cplusplus
}
#endif

#endif /* BVM_ENCLAVE_MEM_H */
