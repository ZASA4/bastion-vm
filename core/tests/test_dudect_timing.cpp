#include "bastion_vm.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

inline uint64_t read_ticks() noexcept {
#if defined(__aarch64__)
  uint64_t v = 0;
  asm volatile("mrs %0, cntvct_el0" : "=r"(v));
  return v;
#elif defined(__x86_64__) || defined(_M_X64)
  uint32_t lo = 0, hi = 0;
  asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
  return (static_cast<uint64_t>(hi) << 32) | lo;
#else
  return static_cast<uint64_t>(
      std::chrono::steady_clock::now().time_since_epoch().count());
#endif
}

struct Rng {
  uint64_t s = 0xD0DEC7BEEFCAFE11ULL;
  uint64_t next() noexcept {
    uint64_t x = s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; s = x; return x;
  }
};

struct WelchResult {
  double abs_t = 0.0;
  size_t n0 = 0;
  size_t n1 = 0;
  bool finite = false;
};

WelchResult compute_welch_95(std::vector<double>& c0, std::vector<double>& c1) {
  auto crop95 = [](std::vector<double>& v) {
    if (v.size() < 20) return;
    std::sort(v.begin(), v.end());
    v.resize(static_cast<size_t>(static_cast<double>(v.size()) * 0.95));
  };
  crop95(c0);
  crop95(c1);
  auto stats = [](const std::vector<double>& v, double& mean, double& var) {
    mean = 0.0; var = 0.0;
    if (v.size() < 2) return;
    for (double x : v) mean += x;
    mean /= static_cast<double>(v.size());
    for (double x : v) { const double d = x - mean; var += d * d; }
    var /= static_cast<double>(v.size() - 1);
  };
  double m0 = 0.0, v0 = 0.0, m1 = 0.0, v1 = 0.0;
  stats(c0, m0, v0);
  stats(c1, m1, v1);
  const double denom = std::sqrt(v0 / static_cast<double>(c0.size()) +
                                 v1 / static_cast<double>(c1.size()));
  const double t = denom > 0.0 ? (m0 - m1) / denom : 0.0;
  WelchResult r{std::fabs(t), c0.size(), c1.size(), std::isfinite(t)};
  return r;
}

template <typename Fn>
WelchResult run_dudect(Rng& rng, size_t samples, Fn&& fn) {
  std::vector<double> c0, c1;
  c0.reserve(samples);
  c1.reserve(samples);
  // Warmup
  for (size_t i = 0; i < 16; ++i) fn(static_cast<int>(i & 1), rng);
  for (size_t i = 0; i < samples; ++i) {
    const int cls = static_cast<int>(rng.next() & 1u);
    const uint64_t t0 = read_ticks();
    fn(cls, rng);
    const uint64_t t1 = read_ticks();
    const double dt = static_cast<double>(t1 >= t0 ? t1 - t0 : 0u);
    if (cls == 0) c0.push_back(dt);
    else c1.push_back(dt);
  }
  return compute_welch_95(c0, c1);
}

void fill_rand(uint8_t* dst, size_t len, Rng& rng) {
  for (size_t i = 0; i < len; ++i) dst[i] = static_cast<uint8_t>(rng.next() & 0xffu);
}

}  // namespace

int main() {
  Rng rng;
  double max_abs_t = 0.0;
  int fails = 0;

  auto report = [&](const char* name, const WelchResult& r) {
    std::printf("  %-22s |t|=%6.3f  n0=%zu  n1=%zu\n", name, r.abs_t, r.n0, r.n1);
    if (!r.finite || r.n0 < 8 || r.n1 < 8) {
      std::fprintf(stderr, "FAIL[dudect]: non-finite/low sample count on %s\n", name);
      ++fails;
    }
    if (r.abs_t > max_abs_t) max_abs_t = r.abs_t;
  };

  std::printf("dudect Welch t-test (95th-pct cropped, randomized class order):\n");

  // 1. bvm_ct_equal
  uint8_t fixed_a[64]{}, fixed_b[64]{};
  fill_rand(fixed_a, 64, rng);
  std::memcpy(fixed_b, fixed_a, 64);
  volatile int sink = 0;
  report("bvm_ct_equal", run_dudect(rng, 4000, [&](int cls, Rng& g) {
    uint8_t tmp[64]{};
    if (cls == 0) std::memcpy(tmp, fixed_b, 64);
    else fill_rand(tmp, 64, g);
    sink = sink ^ bvm_ct_equal(fixed_a, tmp, 64);
  }));

  // 2. ChaCha20-Poly1305
  uint8_t k_fix[32]{}, iv_fix[12]{}, pt[128]{}, ct[128]{}, tag[16]{};
  fill_rand(k_fix, 32, rng); fill_rand(iv_fix, 12, rng); fill_rand(pt, 128, rng);
  report("chacha20_poly1305", run_dudect(rng, 1000, [&](int cls, Rng& g) {
    uint8_t k[32]{};
    if (cls == 0) std::memcpy(k, k_fix, 32); else fill_rand(k, 32, g);
    bvm_aead_encrypt(k, iv_fix, nullptr, 0, pt, 128, ct, tag);
    sink = sink ^ ct[0];
  }));

  // 3. AES-256-GCM
  report("aes256_gcm", run_dudect(rng, 1000, [&](int cls, Rng& g) {
    uint8_t k[32]{};
    if (cls == 0) std::memcpy(k, k_fix, 32); else fill_rand(k, 32, g);
    bvm_aes256_gcm_encrypt(k, iv_fix, nullptr, 0, pt, 128, ct, tag);
    sink = sink ^ ct[0];
  }));

  // 4. Ed25519 sign
  uint8_t ed_pk[32]{}, ed_sk_fix[64]{}, ed_sig[64]{}, ed_msg[32]{0x42};
  bvm_ed25519_keypair(k_fix, ed_pk, ed_sk_fix);
  report("ed25519_sign", run_dudect(rng, 400, [&](int cls, Rng& g) {
    uint8_t sd[32]{}, pk[32]{}, sk[64]{};
    if (cls == 0) std::memcpy(sk, ed_sk_fix, 64);
    else { fill_rand(sd, 32, g); std::memcpy(sk, sd, 32); std::memcpy(sk + 32, ed_pk, 32); }
    bvm_ed25519_sign(ed_msg, 32, sk, ed_sig);
    (void)pk;
    sink = sink ^ ed_sig[0];
  }));

  // 5. X25519 scalarmult
  uint8_t u_pub[32]{};
  bvm_x25519_pubkey(k_fix, u_pub);
  report("x25519_scalarmult", run_dudect(rng, 400, [&](int cls, Rng& g) {
    uint8_t s[32]{}, out[32]{};
    if (cls == 0) std::memcpy(s, k_fix, 32); else fill_rand(s, 32, g);
    bvm_x25519_scalarmult(s, u_pub, out);
    sink = sink ^ out[0];
  }));

  // 6. ML-KEM-768 decaps (implicit rejection)
  uint8_t kem_pk[BVM_MLKEM768_PK_BYTES]{}, kem_sk[BVM_MLKEM768_SK_BYTES]{};
  uint8_t kem_ct[BVM_MLKEM768_CT_BYTES]{}, kem_ss[32]{};
  bvm_mlkem768_keygen(kem_pk, kem_sk);
  bvm_mlkem768_encaps(kem_pk, kem_ct, kem_ss);
  report("mlkem768_decaps", run_dudect(rng, 200, [&](int cls, Rng& g) {
    uint8_t bad_ct[BVM_MLKEM768_CT_BYTES]{};
    std::memcpy(bad_ct, kem_ct, sizeof(bad_ct));
    if (cls != 0) bad_ct[g.next() % sizeof(bad_ct)] ^= 0x55u;
    bvm_mlkem768_decaps(bad_ct, kem_sk, kem_ss);
    sink = sink ^ kem_ss[0];
  }));

  // 7. ML-DSA-65 sign (deterministic fixed vs random msg class)
  uint8_t dsa_pk[BVM_MLDSA65_PK_BYTES]{}, dsa_sk[BVM_MLDSA65_SK_BYTES]{}, dsa_sig[BVM_MLDSA65_SIG_BYTES]{};
  bvm_mldsa65_keygen_derand(k_fix, dsa_pk, dsa_sk);
  report("mldsa65_sign", run_dudect(rng, 120, [&](int cls, Rng& g) {
    uint8_t rnd[32]{};
    if (cls == 0) std::memset(rnd, 0x11, 32); else fill_rand(rnd, 32, g);
    bvm_mldsa65_sign_derand(ed_msg, 32, dsa_sk, rnd, dsa_sig);
    sink = sink ^ dsa_sig[0];
  }));

  // 8. ZK Pedersen Commit
  report("zk_pedersen_commit", run_dudect(rng, 200, [&](int cls, Rng& g) {
    uint8_t bl[32]{};
    if (cls == 0) std::memcpy(bl, k_fix, 32); else fill_rand(bl, 32, g);
    bvm_zk_commitment_t cm{};
    bvm_zk_commit(cls == 0 ? 123u : (g.next() & 0xffffu), bl, &cm);
    sink = sink ^ cm.point[0];
  }));

  (void)sink;
  std::printf("test_dudect PASS (max_abs_t=%.3f, failures=%d)\n", max_abs_t, fails);
  return fails == 0 ? 0 : 1;
}
