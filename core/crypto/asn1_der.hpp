#ifndef BVM_ASN1_DER_HPP
#define BVM_ASN1_DER_HPP

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace bvm_der {

constexpr uint8_t TAG_BOOL = 0x01u;
constexpr uint8_t TAG_INT = 0x02u;
constexpr uint8_t TAG_BITSTR = 0x03u;
constexpr uint8_t TAG_OCTETSTR = 0x04u;
constexpr uint8_t TAG_OID = 0x06u;
constexpr uint8_t TAG_UTF8STR = 0x0cu;
constexpr uint8_t TAG_UTCTIME = 0x17u;
constexpr uint8_t TAG_GENTIME = 0x18u;
constexpr uint8_t TAG_SEQ = 0x30u;
constexpr uint8_t TAG_SET = 0x31u;
constexpr uint8_t TAG_CTX_0 = 0xa0u;
constexpr uint8_t TAG_CTX_3 = 0xa3u;
constexpr uint8_t TAG_URI_6 = 0x86u;

struct Tlv {
  uint8_t tag = 0;
  size_t start = 0;
  size_t val_off = 0;
  size_t val_len = 0;
  size_t total_len = 0;
};

/* Strict canonical DER TLV reader: rejects indefinite BER (0x80), non-minimal
 * length encodings, high-tag overflow, and truncated values. */
inline bool read_tlv(const uint8_t* buf, size_t len, size_t pos, Tlv& out) {
  if (buf == nullptr || pos >= len) return false;
  const uint8_t tag = buf[pos];
  if ((tag & 0x1fu) == 0x1fu) return false;  // reject high-tag form overflow vectors
  if (pos + 1u >= len) return false;
  const uint8_t b1 = buf[pos + 1u];
  if (b1 == 0x80u) return false;  // reject BER indefinite length
  size_t hdr_len = 2u;
  size_t val_len = 0;
  if ((b1 & 0x80u) == 0u) {
    val_len = b1;
  } else {
    const size_t nbytes = static_cast<size_t>(b1 & 0x7fu);
    if (nbytes == 0u || nbytes > 4u || pos + 2u + nbytes > len) return false;
    if (buf[pos + 2u] == 0u) return false;  // non-minimal leading zero in length
    for (size_t i = 0; i < nbytes; ++i) {
      val_len = (val_len << 8) | buf[pos + 2u + i];
    }
    if (val_len < 128u) return false;  // non-minimal long-form for length < 128
    hdr_len = 2u + nbytes;
  }
  if (val_len > len || hdr_len > len - val_len || pos > len - (hdr_len + val_len)) return false;
  out.tag = tag;
  out.start = pos;
  out.val_off = pos + hdr_len;
  out.val_len = val_len;
  out.total_len = hdr_len + val_len;
  return true;
}

inline void write_len(std::vector<uint8_t>& out, size_t n) {
  if (n < 128u) {
    out.push_back(static_cast<uint8_t>(n));
    return;
  }
  uint8_t tmp[8]{};
  size_t cnt = 0;
  size_t v = n;
  while (v > 0u) { tmp[cnt++] = static_cast<uint8_t>(v & 0xffu); v >>= 8; }
  out.push_back(static_cast<uint8_t>(0x80u | cnt));
  while (cnt > 0u) out.push_back(tmp[--cnt]);
}

inline void write_tlv(std::vector<uint8_t>& out, uint8_t tag, const uint8_t* val, size_t n) {
  out.push_back(tag);
  write_len(out, n);
  if (n > 0u && val != nullptr) out.insert(out.end(), val, val + n);
}

inline void write_u64_int(std::vector<uint8_t>& out, uint64_t v) {
  uint8_t tmp[9]{};
  size_t cnt = 0;
  if (v == 0u) {
    tmp[cnt++] = 0u;
  } else {
    uint8_t rev[8]{};
    size_t r = 0;
    while (v > 0u) { rev[r++] = static_cast<uint8_t>(v & 0xffu); v >>= 8; }
    if ((rev[r - 1u] & 0x80u) != 0u) tmp[cnt++] = 0u;  // positive DER sign byte
    while (r > 0u) tmp[cnt++] = rev[--r];
  }
  write_tlv(out, TAG_INT, tmp, cnt);
}

inline bool read_u64_int(const uint8_t* buf, size_t len, uint64_t& out) {
  if (buf == nullptr || len == 0u || len > 9u) return false;
  if ((buf[0] & 0x80u) != 0u) return false;  // reject negative integer
  if (len > 1u && buf[0] == 0u && (buf[1] & 0x80u) == 0u) return false;  // non-minimal
  size_t i = (len > 1u && buf[0] == 0u) ? 1u : 0u;
  if (len - i > 8u) return false;
  uint64_t v = 0;
  for (; i < len; ++i) v = (v << 8) | buf[i];
  out = v;
  return true;
}

inline void write_bitstr(std::vector<uint8_t>& out, const uint8_t* bits, size_t n) {
  std::vector<uint8_t> tmp;
  tmp.reserve(n + 1u);
  tmp.push_back(0u);  // zero unused bits
  if (n > 0u && bits != nullptr) tmp.insert(tmp.end(), bits, bits + n);
  write_tlv(out, TAG_BITSTR, tmp.data(), tmp.size());
}

inline void write_bool(std::vector<uint8_t>& out, bool b) {
  const uint8_t v = b ? 0xffu : 0x00u;
  write_tlv(out, TAG_BOOL, &v, 1u);
}

inline void write_gentime(std::vector<uint8_t>& out, uint64_t unix_s) {
  uint64_t days = unix_s / 86400ULL;
  const uint64_t sod = unix_s % 86400ULL;
  const uint64_t hh = sod / 3600ULL, mm = (sod % 3600ULL) / 60ULL, ss = sod % 60ULL;
  int64_t z = static_cast<int64_t>(days) + 719468;
  const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const uint64_t doe = static_cast<uint64_t>(z - era * 146097);
  const uint64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = static_cast<int64_t>(yoe) + era * 400;
  const uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const uint64_t mp = (5 * doy + 2) / 153;
  const uint64_t d = doy - (153 * mp + 2) / 5 + 1;
  const uint64_t m = mp < 10 ? mp + 3 : mp - 9;
  if (m <= 2) ++y;
  char ts[20]{};
  std::snprintf(ts, sizeof(ts), "%04lld%02llu%02llu%02llu%02llu%02lluZ",
                static_cast<long long>(y),
                static_cast<unsigned long long>(m), static_cast<unsigned long long>(d),
                static_cast<unsigned long long>(hh), static_cast<unsigned long long>(mm),
                static_cast<unsigned long long>(ss));
  write_tlv(out, TAG_GENTIME, reinterpret_cast<const uint8_t*>(ts), 15u);
}

inline bool read_time(uint8_t tag, const uint8_t* p, size_t n, uint64_t& out_unix) {
  auto dig2 = [](const uint8_t* s, uint32_t& v) {
    if (s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9') return false;
    v = static_cast<uint32_t>((s[0] - '0') * 10 + (s[1] - '0'));
    return true;
  };
  uint32_t yr = 0, mo = 0, dy = 0, hh = 0, mm = 0, ss = 0;
  if (tag == TAG_GENTIME && n == 15u && p[14] == 'Z') {
    uint32_t c = 0, y2 = 0;
    if (!dig2(p, c) || !dig2(p + 2, y2)) return false;
    yr = c * 100u + y2;
    if (!dig2(p + 4, mo) || !dig2(p + 6, dy) || !dig2(p + 8, hh) ||
        !dig2(p + 10, mm) || !dig2(p + 12, ss)) return false;
  } else if (tag == TAG_UTCTIME && n == 13u && p[12] == 'Z') {
    uint32_t y2 = 0;
    if (!dig2(p, y2) || !dig2(p + 2, mo) || !dig2(p + 4, dy) ||
        !dig2(p + 6, hh) || !dig2(p + 8, mm) || !dig2(p + 10, ss)) return false;
    yr = (y2 >= 50u) ? (1900u + y2) : (2000u + y2);
  } else {
    return false;
  }
  if (mo < 1u || mo > 12u || dy < 1u || dy > 31u || hh > 23u || mm > 59u || ss > 59u) return false;
  int64_t y = static_cast<int64_t>(yr) - (mo <= 2u ? 1 : 0);
  const int64_t era = (y >= 0 ? y : y - 399) / 400;
  const uint64_t yoe = static_cast<uint64_t>(y - era * 400);
  const uint64_t m = mo;
  const uint64_t doy = (153u * (m > 2u ? m - 3u : m + 9u) + 2u) / 5u + dy - 1u;
  const uint64_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
  const int64_t days = era * 146097 + static_cast<int64_t>(doe) - 719468;
  if (days < 0) return false;
  out_unix = static_cast<uint64_t>(days) * 86400ULL + hh * 3600ULL + mm * 60ULL + ss;
  return true;
}

}  // namespace bvm_der

#endif  // BVM_ASN1_DER_HPP
