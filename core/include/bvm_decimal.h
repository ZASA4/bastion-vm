#ifndef BVM_DECIMAL_H
#define BVM_DECIMAL_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Exact 128-bit Fixed-Point Micro-Decimal (scale = 10^6, zero IEEE-754 drift). */
#define BVM_DEC_SCALE 1000000LL

typedef struct bvm_decimal_s {
  int64_t hi;
  uint64_t lo;
} bvm_decimal_t;

BVM_API int32_t bvm_dec_from_i64(int64_t whole, bvm_decimal_t* out);
BVM_API int32_t bvm_dec_parse(const char* s, size_t len, bvm_decimal_t* out);
BVM_API int32_t bvm_dec_format(const bvm_decimal_t* v, char* buf, size_t cap, size_t* out_len);
BVM_API int32_t bvm_dec_add(const bvm_decimal_t* a, const bvm_decimal_t* b, bvm_decimal_t* out);
BVM_API int32_t bvm_dec_sub(const bvm_decimal_t* a, const bvm_decimal_t* b, bvm_decimal_t* out);
BVM_API int32_t bvm_dec_mul_bps(const bvm_decimal_t* a, int64_t bps, bvm_decimal_t* out);
BVM_API int bvm_dec_cmp(const bvm_decimal_t* a, const bvm_decimal_t* b);

#ifdef __cplusplus
}
#endif

#endif /* BVM_DECIMAL_H */
