#include "bvm_post.h"
#include "bvm_crypto.h"
#include "bvm_kms.h"
#include "bvm_pqc.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

namespace {

std::atomic<uint32_t> g_fault_mask{0};

bool eq_hex_k(const uint8_t* d, size_t n, const char* hex) {
  for (size_t i = 0; i < n; ++i) {
    auto nib = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    const int hi = nib(hex[2 * i]), lo = nib(hex[2 * i + 1]);
    if (hi < 0 || lo < 0 || d[i] != static_cast<uint8_t>((hi << 4) | lo)) return false;
  }
  return true;
}

bool kat_sha256() {
  uint8_t h[32]{};
  bvm_sha256(reinterpret_cast<const uint8_t*>("abc"), 3, h);
  return eq_hex_k(h, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

bool kat_sha3_256() {
  uint8_t h[32]{};
  bvm_sha3_256(reinterpret_cast<const uint8_t*>("abc"), 3, h);
  return eq_hex_k(h, 32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
}

bool kat_aead() {
  uint8_t key[32]{}, nonce[12]{}, ct[16]{}, tag[16]{}, pt[16]{};
  for (int i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(0x80u + i);
  nonce[0] = 0x07; nonce[4] = 0x40; nonce[5] = 0x41; nonce[6] = 0x42; nonce[7] = 0x43;
  const uint8_t msg[16] = "POST-AEAD-CHECK";
  if (bvm_aead_encrypt(key, nonce, nullptr, 0, msg, 16, ct, tag) != BVM_OK) return false;
  if (bvm_aead_decrypt(key, nonce, nullptr, 0, ct, 16, tag, pt) != BVM_OK) return false;
  if (!bvm_ct_equal(msg, pt, 16)) return false;
  tag[0] ^= 1u;
  return bvm_aead_decrypt(key, nonce, nullptr, 0, ct, 16, tag, pt) == BVM_ERR_AUTH_FAIL;
}

bool kat_ed25519() {
  const uint8_t seed[32]{
    0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60
  };
  uint8_t pk[32]{}, sk[64]{}, sig[64]{};
  bvm_ed25519_keypair(seed, pk, sk);
  bvm_ed25519_sign(nullptr, 0, sk, sig);
  return eq_hex_k(pk, 32, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a") &&
         bvm_ed25519_verify(nullptr, 0, pk, sig) == BVM_OK;
}

bool kat_x25519() {
  const uint8_t a[32]{
    0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
    0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
  };
  uint8_t apk[32]{};
  if (bvm_x25519_pubkey(a, apk) != BVM_OK) return false;
  return eq_hex_k(apk, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
}

bool kat_hkdf() {
  uint8_t ikm[22]{}, salt[13]{}, info[10]{}, prk[32]{}, okm[32]{};
  std::memset(ikm, 0x0b, sizeof(ikm));
  for (int i = 0; i < 13; ++i) salt[i] = static_cast<uint8_t>(i);
  for (int i = 0; i < 10; ++i) info[i] = static_cast<uint8_t>(0xf0u + i);
  if (bvm_hkdf_extract(salt, sizeof(salt), ikm, sizeof(ikm), prk) != BVM_OK) return false;
  if (bvm_hkdf_expand(prk, info, sizeof(info), okm, sizeof(okm)) != BVM_OK) return false;
  return eq_hex_k(prk, 32, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
}

bool kat_shamir() {
  uint8_t sec[32]{}, seed[32]{}, rec[32]{};
  for (int i = 0; i < 32; ++i) { sec[i] = static_cast<uint8_t>(i + 5); seed[i] = static_cast<uint8_t>(0x33u + i); }
  bvm_shamir_share_t sh[5]{};
  if (bvm_shamir_split(sec, 3, 5, seed, sh) != BVM_OK) return false;
  bvm_shamir_share_t pick[3] = {sh[0], sh[2], sh[4]};
  if (bvm_shamir_combine(pick, 3, rec) != BVM_OK) return false;
  return bvm_ct_equal(sec, rec, 32) == 1;
}

bool kat_mlkem768() {
  uint8_t coins[64]{}, ecoins[32]{};
  coins[0] = 0x42; coins[32] = 0x99; ecoins[0] = 0x7a;
  uint8_t pk[BVM_MLKEM768_PK_BYTES]{}, sk[BVM_MLKEM768_SK_BYTES]{};
  uint8_t ct[BVM_MLKEM768_CT_BYTES]{}, ss1[32]{}, ss2[32]{}, ss_rej[32]{};
  if (bvm_mlkem768_keygen_derand(coins, pk, sk) != BVM_OK) return false;
  if (bvm_mlkem768_encaps_derand(pk, ecoins, ct, ss1) != BVM_OK) return false;
  if (bvm_mlkem768_decaps(ct, sk, ss2) != BVM_OK) return false;
  if (!bvm_ct_equal(ss1, ss2, 32)) return false;
  ct[0] ^= 0x01u;
  if (bvm_mlkem768_decaps(ct, sk, ss_rej) != BVM_OK) return false;
  return !bvm_ct_equal(ss1, ss_rej, 32);
}

void build_attest_msg(const bvm_post_report_t* r, uint8_t out[40]) {
  std::memcpy(out, &r->passed, 4);
  std::memcpy(out + 4, &r->kat_mask, 4);
  std::memcpy(out + 8, r->binary_sha256, 32);
}

std::string self_exe_path() {
#if defined(__APPLE__)
  uint32_t sz = 0;
  _NSGetExecutablePath(nullptr, &sz);
  if (sz == 0) return {};
  std::string p(sz, '\0');
  if (_NSGetExecutablePath(p.data(), &sz) != 0) return {};
  const size_t nul = p.find('\0');
  if (nul != std::string::npos) p.resize(nul);
  return p;
#else
  char buf[4096]{};
  const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n <= 0) return {};
  return std::string(buf, static_cast<size_t>(n));
#endif
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_post_binary_digest(uint8_t out_sha256[32]) {
  if (out_sha256 == nullptr) return BVM_ERR_INVALID_ARG;
  const std::string path = self_exe_path();
  if (path.empty()) return BVM_ERR_INTERNAL;
  std::ifstream f(path, std::ios::binary | std::ios::ate);
  if (!f) return BVM_ERR_INTERNAL;
  const std::streamsize sz = f.tellg();
  if (sz <= 0 || sz > 256LL * 1024LL * 1024LL) return BVM_ERR_INTERNAL;
  f.seekg(0, std::ios::beg);
  std::vector<uint8_t> data(static_cast<size_t>(sz));
  if (!f.read(reinterpret_cast<char*>(data.data()), sz)) return BVM_ERR_INTERNAL;
  return bvm_sha256(data.data(), data.size(), out_sha256);
}

BVM_API void bvm_post_set_fault_inject(uint32_t fault_kat_mask) {
  g_fault_mask.store(fault_kat_mask);
}

BVM_API int32_t bvm_post_run(const uint8_t signer_sk[64], bvm_post_report_t* out_report) {
  if (out_report == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(out_report, 0, sizeof(*out_report));
  const auto t0 = std::chrono::steady_clock::now();
  const uint32_t fault = g_fault_mask.load();
  uint32_t mask = 0;
  if (!(fault & BVM_POST_KAT_SHA256) && kat_sha256()) mask |= BVM_POST_KAT_SHA256;
  if (!(fault & BVM_POST_KAT_SHA3_256) && kat_sha3_256()) mask |= BVM_POST_KAT_SHA3_256;
  if (!(fault & BVM_POST_KAT_AEAD) && kat_aead()) mask |= BVM_POST_KAT_AEAD;
  if (!(fault & BVM_POST_KAT_ED25519) && kat_ed25519()) mask |= BVM_POST_KAT_ED25519;
  if (!(fault & BVM_POST_KAT_X25519) && kat_x25519()) mask |= BVM_POST_KAT_X25519;
  if (!(fault & BVM_POST_KAT_HKDF) && kat_hkdf()) mask |= BVM_POST_KAT_HKDF;
  if (!(fault & BVM_POST_KAT_SHAMIR) && kat_shamir()) mask |= BVM_POST_KAT_SHAMIR;
  if (!(fault & BVM_POST_KAT_MLKEM768) && kat_mlkem768()) mask |= BVM_POST_KAT_MLKEM768;

  out_report->kat_mask = mask;
  out_report->binary_digest_ok = (bvm_post_binary_digest(out_report->binary_sha256) == BVM_OK) ? 1u : 0u;
  out_report->passed = (mask == BVM_POST_KAT_ALL && out_report->binary_digest_ok == 1u) ? 1u : 0u;
  out_report->elapsed_us = static_cast<uint32_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - t0).count());

  if (signer_sk != nullptr) {
    std::memcpy(out_report->signer_pk, signer_sk + 32, 32);
    uint8_t msg[40]{};
    build_attest_msg(out_report, msg);
    bvm_ed25519_sign(msg, sizeof(msg), signer_sk, out_report->signature);
  }
  return out_report->passed ? BVM_OK : BVM_ERR_POST_FAILED;
}

BVM_API int32_t bvm_post_verify_report(const bvm_post_report_t* report,
                                       const uint8_t trusted_pk[32]) {
  if (report == nullptr || trusted_pk == nullptr) return BVM_ERR_INVALID_ARG;
  if (!report->passed || report->kat_mask != BVM_POST_KAT_ALL || !report->binary_digest_ok) {
    return BVM_ERR_POST_FAILED;
  }
  if (!bvm_ct_equal(report->signer_pk, trusted_pk, 32)) return BVM_ERR_AUTH_FAIL;
  uint8_t msg[40]{};
  build_attest_msg(report, msg);
  return bvm_ed25519_verify(msg, sizeof(msg), trusted_pk, report->signature);
}

}  // extern "C"
