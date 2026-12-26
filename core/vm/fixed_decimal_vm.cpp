#include "bvm_decimal.h"

#include <cstring>
#include <limits>

namespace {

using i128 = __int128;
using u128 = unsigned __int128;

inline i128 unpack(const bvm_decimal_t* d) {
  const u128 u = (static_cast<u128>(static_cast<uint64_t>(d->hi)) << 64) | d->lo;
  return static_cast<i128>(u);
}

inline void pack(i128 v, bvm_decimal_t* out) {
  const u128 u = static_cast<u128>(v);
  out->hi = static_cast<int64_t>(u >> 64);
  out->lo = static_cast<uint64_t>(u);
}

constexpr i128 kMaxI128 = static_cast<i128>((static_cast<u128>(1) << 127) - 1u);
constexpr i128 kMinI128 = -kMaxI128 - 1;

}  // namespace

extern "C" {

BVM_API int32_t bvm_dec_from_i64(int64_t whole, bvm_decimal_t* out) {
  if (!out) return BVM_ERR_INVALID_ARG;
  const i128 v = static_cast<i128>(whole) * static_cast<i128>(BVM_DEC_SCALE);
  pack(v, out);
  return BVM_OK;
}

BVM_API int32_t bvm_dec_parse(const char* s, size_t len, bvm_decimal_t* out) {
  if (!s || !out || len == 0) return BVM_ERR_INVALID_ARG;
  size_t i = 0;
  bool neg = false;
  if (s[i] == '-') { neg = true; ++i; }
  else if (s[i] == '+') { ++i; }
  if (i >= len) return BVM_ERR_INVALID_ARG;

  u128 mag = 0;
  bool saw_digit = false;
  while (i < len && s[i] >= '0' && s[i] <= '9') {
    saw_digit = true;
    const u128 d = static_cast<u128>(s[i] - '0');
    if (mag > (static_cast<u128>(kMaxI128) - d) / 10u) return BVM_ERR_INVALID_ARG;
    mag = mag * 10u + d;
    ++i;
  }
  if (mag > static_cast<u128>(kMaxI128) / static_cast<u128>(BVM_DEC_SCALE)) {
    return BVM_ERR_INVALID_ARG;
  }
  mag *= static_cast<u128>(BVM_DEC_SCALE);

  if (i < len && s[i] == '.') {
    ++i;
    u128 place = static_cast<u128>(BVM_DEC_SCALE) / 10u;
    while (i < len && s[i] >= '0' && s[i] <= '9') {
      saw_digit = true;
      const u128 d = static_cast<u128>(s[i] - '0');
      if (place > 0) {
        if (mag > static_cast<u128>(kMaxI128) - d * place) return BVM_ERR_INVALID_ARG;
        mag += d * place;
        place /= 10u;
      }
      ++i;
    }
  }
  if (!saw_digit || i != len) return BVM_ERR_INVALID_ARG;
  pack(neg ? -static_cast<i128>(mag) : static_cast<i128>(mag), out);
  return BVM_OK;
}

BVM_API int32_t bvm_dec_format(const bvm_decimal_t* v, char* buf, size_t cap, size_t* out_len) {
  if (!v || !out_len) return BVM_ERR_INVALID_ARG;
  i128 val = unpack(v);
  bool neg = val < 0;
  u128 mag = neg ? static_cast<u128>(-(val + 1)) + 1u : static_cast<u128>(val);
  u128 whole = mag / static_cast<u128>(BVM_DEC_SCALE);
  uint32_t frac = static_cast<uint32_t>(mag % static_cast<u128>(BVM_DEC_SCALE));

  char tmp[64]{};
  size_t pos = 0;
  if (whole == 0) {
    tmp[pos++] = '0';
  } else {
    char rev[48]{};
    size_t rp = 0;
    while (whole > 0) { rev[rp++] = static_cast<char>('0' + (whole % 10u)); whole /= 10u; }
    while (rp > 0) tmp[pos++] = rev[--rp];
  }
  char out_tmp[80]{};
  size_t olen = 0;
  if (neg && (val != 0)) out_tmp[olen++] = '-';
  std::memcpy(out_tmp + olen, tmp, pos);
  olen += pos;
  out_tmp[olen++] = '.';
  for (int k = 5; k >= 0; --k) {
    out_tmp[olen + static_cast<size_t>(k)] = static_cast<char>('0' + (frac % 10u));
    frac /= 10u;
  }
  olen += 6u;
  *out_len = olen;
  if (buf == nullptr || cap < olen + 1u) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memcpy(buf, out_tmp, olen);
  buf[olen] = '\0';
  return BVM_OK;
}

BVM_API int32_t bvm_dec_add(const bvm_decimal_t* a, const bvm_decimal_t* b, bvm_decimal_t* out) {
  if (!a || !b || !out) return BVM_ERR_INVALID_ARG;
  const i128 x = unpack(a), y = unpack(b);
  if ((y > 0 && x > kMaxI128 - y) || (y < 0 && x < kMinI128 - y)) return BVM_ERR_INVALID_ARG;
  pack(x + y, out);
  return BVM_OK;
}

BVM_API int32_t bvm_dec_sub(const bvm_decimal_t* a, const bvm_decimal_t* b, bvm_decimal_t* out) {
  if (!a || !b || !out) return BVM_ERR_INVALID_ARG;
  const i128 x = unpack(a), y = unpack(b);
  if ((y < 0 && x > kMaxI128 + y) || (y > 0 && x < kMinI128 + y)) return BVM_ERR_INVALID_ARG;
  pack(x - y, out);
  return BVM_OK;
}

BVM_API int32_t bvm_dec_mul_bps(const bvm_decimal_t* a, int64_t bps, bvm_decimal_t* out) {
  if (!a || !out) return BVM_ERR_INVALID_ARG;
  const i128 x = unpack(a);
  if (bps == 0 || x == 0) { pack(0, out); return BVM_OK; }
  const bool neg = (x < 0) ^ (bps < 0);
  const u128 ax = x < 0 ? static_cast<u128>(-(x + 1)) + 1u : static_cast<u128>(x);
  const u128 ab = bps < 0 ? static_cast<u128>(-(bps + 1)) + 1u : static_cast<u128>(bps);
  if (ax > static_cast<u128>(kMaxI128) / ab) return BVM_ERR_INVALID_ARG;
  const u128 res = (ax * ab) / 10000u;
  pack(neg ? -static_cast<i128>(res) : static_cast<i128>(res), out);
  return BVM_OK;
}

BVM_API int bvm_dec_cmp(const bvm_decimal_t* a, const bvm_decimal_t* b) {
  if (!a || !b) return 0;
  const i128 x = unpack(a), y = unpack(b);
  return (x < y) ? -1 : ((x > y) ? 1 : 0);
}

}  // extern "C"
