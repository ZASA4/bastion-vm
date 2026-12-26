#ifndef BVM_ED25519_FE_HPP
#define BVM_ED25519_FE_HPP
#include <cstdint>
#include <cstring>
namespace bvm_ed {

using u128 = unsigned __int128;
constexpr uint64_t MASK51 = (1ULL << 51) - 1ULL;

struct Fe { uint64_t v[5]{}; };
struct Point { Fe x, y, z, t; };

inline uint64_t load_le64(const uint8_t* p) {
  uint64_t r = 0;
  for (int i = 0; i < 8; ++i) r |= static_cast<uint64_t>(p[i]) << (i * 8);
  return r;
}

inline Fe fe_zero() { return Fe{{0, 0, 0, 0, 0}}; }
inline Fe fe_one() { return Fe{{1, 0, 0, 0, 0}}; }

inline Fe fe_reduce(Fe a) {
  uint64_t c;
  c = a.v[0] >> 51; a.v[0] &= MASK51; a.v[1] += c;
  c = a.v[1] >> 51; a.v[1] &= MASK51; a.v[2] += c;
  c = a.v[2] >> 51; a.v[2] &= MASK51; a.v[3] += c;
  c = a.v[3] >> 51; a.v[3] &= MASK51; a.v[4] += c;
  c = a.v[4] >> 51; a.v[4] &= MASK51; a.v[0] += c * 19ULL;
  c = a.v[0] >> 51; a.v[0] &= MASK51; a.v[1] += c;
  return a;
}

inline Fe fe_add(const Fe& a, const Fe& b) {
  Fe r;
  for (int i = 0; i < 5; ++i) r.v[i] = a.v[i] + b.v[i];
  return fe_reduce(r);
}

inline Fe fe_sub(const Fe& a, const Fe& b) {
  // Add 2*p before subtracting so limbs never underflow.
  constexpr uint64_t TWO_P0 = 0xfffffffffffdaULL;
  constexpr uint64_t TWO_P1 = 0xffffffffffffeULL;
  Fe r;
  r.v[0] = a.v[0] + TWO_P0 - b.v[0];
  r.v[1] = a.v[1] + TWO_P1 - b.v[1];
  r.v[2] = a.v[2] + TWO_P1 - b.v[2];
  r.v[3] = a.v[3] + TWO_P1 - b.v[3];
  r.v[4] = a.v[4] + TWO_P1 - b.v[4];
  return fe_reduce(r);
}

inline Fe fe_neg(const Fe& a) { return fe_sub(fe_zero(), a); }

inline Fe fe_mul(const Fe& a, const Fe& b) {
  const uint64_t a0=a.v[0], a1=a.v[1], a2=a.v[2], a3=a.v[3], a4=a.v[4];
  const uint64_t b0=b.v[0], b1=b.v[1], b2=b.v[2], b3=b.v[3], b4=b.v[4];
  const uint64_t b1_19=b1*19, b2_19=b2*19, b3_19=b3*19, b4_19=b4*19;
  u128 r0 = (u128)a0*b0 + (u128)a1*b4_19 + (u128)a2*b3_19 + (u128)a3*b2_19 + (u128)a4*b1_19;
  u128 r1 = (u128)a0*b1 + (u128)a1*b0    + (u128)a2*b4_19 + (u128)a3*b3_19 + (u128)a4*b2_19;
  u128 r2 = (u128)a0*b2 + (u128)a1*b1    + (u128)a2*b0    + (u128)a3*b4_19 + (u128)a4*b3_19;
  u128 r3 = (u128)a0*b3 + (u128)a1*b2    + (u128)a2*b1    + (u128)a3*b0    + (u128)a4*b4_19;
  u128 r4 = (u128)a0*b4 + (u128)a1*b3    + (u128)a2*b2    + (u128)a3*b1    + (u128)a4*b0;
  u128 c;
  c = r0 >> 51; r0 &= MASK51; r1 += c;
  c = r1 >> 51; r1 &= MASK51; r2 += c;
  c = r2 >> 51; r2 &= MASK51; r3 += c;
  c = r3 >> 51; r3 &= MASK51; r4 += c;
  c = r4 >> 51; r4 &= MASK51; r0 += c * 19ULL;
  c = r0 >> 51; r0 &= MASK51; r1 += c;
  Fe out{{(uint64_t)r0,(uint64_t)r1,(uint64_t)r2,(uint64_t)r3,(uint64_t)r4}};
  return fe_reduce(out);
}

inline Fe fe_sq(const Fe& a) {
  const uint64_t a0=a.v[0], a1=a.v[1], a2=a.v[2], a3=a.v[3], a4=a.v[4];
  const uint64_t a0_2=a0*2, a1_2=a1*2, a1_38=a1*38, a2_38=a2*38, a3_19=a3*19, a3_38=a3*38, a4_19=a4*19;
  u128 r0 = (u128)a0*a0 + (u128)a1_38*a4 + (u128)a2_38*a3;
  u128 r1 = (u128)a0_2*a1 + (u128)a2_38*a4 + (u128)a3_19*a3;
  u128 r2 = (u128)a0_2*a2 + (u128)a1*a1 + (u128)a3_38*a4;
  u128 r3 = (u128)a0_2*a3 + (u128)a1_2*a2 + (u128)a4_19*a4;
  u128 r4 = (u128)a0_2*a4 + (u128)a1_2*a3 + (u128)a2*a2;
  u128 c = r0 >> 51; r0 &= MASK51; r1 += c;
  c = r1 >> 51; r1 &= MASK51; r2 += c; c = r2 >> 51; r2 &= MASK51; r3 += c;
  c = r3 >> 51; r3 &= MASK51; r4 += c; c = r4 >> 51; r4 &= MASK51; r0 += c * 19ULL;
  c = r0 >> 51; r0 &= MASK51; r1 += c;
  return fe_reduce(Fe{{(uint64_t)r0,(uint64_t)r1,(uint64_t)r2,(uint64_t)r3,(uint64_t)r4}});
}

inline Fe fe_pow25523(const Fe& z) {
  Fe t0 = fe_sq(z), t1 = fe_sq(fe_sq(t0)); t1 = fe_mul(z, t1); t0 = fe_mul(t0, t1);
  Fe t2 = fe_mul(t1, fe_sq(t0)); t1 = t2;
  for (int i = 0; i < 5; ++i) t1 = fe_sq(t1);
  t0 = fe_mul(t1, t2); t1 = t0;
  for (int i = 0; i < 10; ++i) t1 = fe_sq(t1);
  t1 = fe_mul(t1, t0); Fe t3 = t1;
  for (int i = 0; i < 20; ++i) t3 = fe_sq(t3);
  t1 = fe_mul(t3, t1); for (int i = 0; i < 10; ++i) t1 = fe_sq(t1);
  t0 = fe_mul(t1, t0); t1 = t0;
  for (int i = 0; i < 50; ++i) t1 = fe_sq(t1);
  t1 = fe_mul(t1, t0); t3 = t1;
  for (int i = 0; i < 100; ++i) t3 = fe_sq(t3);
  t1 = fe_mul(t3, t1); for (int i = 0; i < 50; ++i) t1 = fe_sq(t1);
  t0 = fe_mul(t1, t0); return fe_mul(fe_sq(fe_sq(t0)), z);
}

inline Fe fe_inv(const Fe& z) {
  // z^(p-2) = (z^(2^252 - 3))^8 * z^3 = z^(2^255 - 21)
  Fe t = fe_sq(fe_sq(fe_sq(fe_pow25523(z))));
  return fe_mul(t, fe_mul(fe_sq(z), z));
}

inline Fe fe_frombytes(const uint8_t s[32]) {
  uint64_t l0 = load_le64(s + 0);
  uint64_t l1 = load_le64(s + 8);
  uint64_t l2 = load_le64(s + 16);
  uint64_t l3 = load_le64(s + 24);
  Fe h;
  h.v[0] = l0 & MASK51;
  h.v[1] = ((l0 >> 51) | (l1 << 13)) & MASK51;
  h.v[2] = ((l1 >> 38) | (l2 << 26)) & MASK51;
  h.v[3] = ((l2 >> 25) | (l3 << 39)) & MASK51;
  h.v[4] = (l3 >> 12) & MASK51;
  return fe_reduce(h);
}

inline void fe_tobytes(uint8_t s[32], const Fe& h_in) {
  Fe h = fe_reduce(h_in);
  // Canonical reduction modulo 2^255 - 19
  uint64_t q = (h.v[0] + 19ULL) >> 51;
  q = (h.v[1] + q) >> 51;
  q = (h.v[2] + q) >> 51;
  q = (h.v[3] + q) >> 51;
  q = (h.v[4] + q) >> 51;
  h.v[0] += 19ULL * q;
  uint64_t c = h.v[0] >> 51; h.v[0] &= MASK51; h.v[1] += c;
  c = h.v[1] >> 51; h.v[1] &= MASK51; h.v[2] += c;
  c = h.v[2] >> 51; h.v[2] &= MASK51; h.v[3] += c;
  c = h.v[3] >> 51; h.v[3] &= MASK51; h.v[4] += c;
  h.v[4] &= MASK51;
  uint64_t l0 = h.v[0] | (h.v[1] << 51), l1 = (h.v[1] >> 13) | (h.v[2] << 38);
  uint64_t l2 = (h.v[2] >> 26) | (h.v[3] << 25), l3 = (h.v[3] >> 39) | (h.v[4] << 12);
  std::memcpy(s, &l0, 8); std::memcpy(s + 8, &l1, 8); std::memcpy(s + 16, &l2, 8); std::memcpy(s + 24, &l3, 8);
}

inline bool fe_is_zero(const Fe& a) {
  uint8_t b[32]{};
  fe_tobytes(b, a);
  uint8_t d = 0;
  for (int i = 0; i < 32; ++i) d |= b[i];
  return d == 0;
}

inline uint8_t fe_is_neg(const Fe& a) {
  uint8_t b[32]{};
  fe_tobytes(b, a);
  return b[0] & 1u;
}

inline Fe fe_d() {
  static const Fe kD = fe_frombytes((const uint8_t[32]){
    0xa3,0x78,0x59,0x13,0xca,0x4d,0xeb,0x75,0xab,0xd8,0x41,0x41,0x4d,0x0a,0x70,0x00,
    0x98,0xe8,0x79,0x77,0x79,0x40,0xc7,0x8c,0x73,0xfe,0x6f,0x2b,0xee,0x6c,0x03,0x52
  });
  return kD;
}

inline Fe fe_sqrtm1() {
  static const Fe kS = fe_frombytes((const uint8_t[32]){
    0xb0,0xa0,0x0e,0x4a,0x27,0x1b,0xee,0xc4,0x78,0xe4,0x2f,0xad,0x06,0x18,0x43,0x2f,
    0xa7,0xd7,0xfb,0x3d,0x99,0x00,0x4d,0x2b,0x0b,0xdf,0xc1,0x4f,0x80,0x24,0x83,0x2b
  });
  return kS;
}

inline Point pt_zero() { return Point{fe_zero(), fe_one(), fe_one(), fe_zero()}; }

inline Point pt_add(const Point& p, const Point& q) {
  static const Fe d2 = fe_add(fe_d(), fe_d());
  Fe a = fe_mul(fe_sub(p.y, p.x), fe_sub(q.y, q.x));
  Fe b = fe_mul(fe_add(p.y, p.x), fe_add(q.y, q.x));
  Fe c = fe_mul(fe_mul(p.t, q.t), d2);
  Fe d = fe_mul(fe_add(p.z, p.z), q.z);
  Fe e = fe_sub(b, a);
  Fe f = fe_sub(d, c);
  Fe g = fe_add(d, c);
  Fe h = fe_add(b, a);
  return Point{fe_mul(e, f), fe_mul(g, h), fe_mul(f, g), fe_mul(e, h)};
}

inline Point pt_base() {
  static const uint8_t bx[32] = {
    0x1a,0xd5,0x25,0x8f,0x60,0x2d,0x56,0xc9,0xb2,0xa7,0x25,0x95,0x60,0xc7,0x2c,0x69,
    0x5c,0xdc,0xd6,0xfd,0x31,0xe2,0xa4,0xc0,0xfe,0x53,0x6e,0xcd,0xd3,0x36,0x69,0x21
  };
  static const uint8_t by[32] = {
    0x58,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
    0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66
  };
  Fe x = fe_frombytes(bx), y = fe_frombytes(by);
  return Point{x, y, fe_one(), fe_mul(x, y)};
}

inline Point pt_scalarmult(const Point& p, const uint8_t s[32]) {
  Point r = pt_zero();
  Point base = p;
  for (int i = 0; i < 256; ++i) {
    if ((s[i >> 3] >> (i & 7)) & 1u) r = pt_add(r, base);
    base = pt_add(base, base);
  }
  return r;
}

inline void pt_encode(uint8_t out[32], const Point& p) {
  Fe zi = fe_inv(p.z);
  Fe x = fe_mul(p.x, zi);
  Fe y = fe_mul(p.y, zi);
  fe_tobytes(out, y);
  out[31] |= static_cast<uint8_t>(fe_is_neg(x) << 7);
}

inline bool pt_decode(Point& out, const uint8_t s[32]) {
  uint8_t copy[32]{};
  std::memcpy(copy, s, 32);
  uint8_t sign = (copy[31] >> 7) & 1u;
  copy[31] &= 0x7fu;
  Fe y = fe_frombytes(copy);
  uint8_t canon[32]{};
  fe_tobytes(canon, y);
  if (std::memcmp(copy, canon, 32) != 0) return false;  // non-canonical y >= p
  Fe y2 = fe_sq(y);
  Fe u = fe_sub(y2, fe_one());
  Fe v = fe_add(fe_mul(y2, fe_d()), fe_one());
  Fe v3 = fe_mul(fe_sq(v), v);
  Fe v7 = fe_mul(fe_sq(v3), v);
  Fe x = fe_mul(fe_mul(u, v3), fe_pow25523(fe_mul(u, v7)));
  Fe check = fe_mul(fe_sq(x), v);
  if (!fe_is_zero(fe_sub(check, u))) {
    if (!fe_is_zero(fe_add(check, u))) return false;
    x = fe_mul(x, fe_sqrtm1());
  }
  if (fe_is_zero(x) && sign == 1u) return false;
  if (fe_is_neg(x) != sign) x = fe_neg(x);
  out = Point{x, y, fe_one(), fe_mul(x, y)};
  return true;
}

}  // namespace bvm_ed

#endif  // BVM_ED25519_FE_HPP
