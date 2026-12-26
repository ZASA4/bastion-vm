#include "bvm_aes_gcm.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

void chk_g(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[aes_gcm]: %s\n", name); ++fails; }
}

bool hex_to_bytes(const char* hex, uint8_t* out, size_t n) {
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < n; ++i) {
    const int hi = nib(hex[i * 2]), lo = nib(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

void run_nist_vec(const char* name, const char* key_h, const char* iv_h,
                  const char* aad_h, size_t aad_len, const char* pt_h, size_t len,
                  const char* ct_h, const char* tag_h, int& fails) {
  uint8_t key[32]{}, iv[12]{}, exp_tag[16]{}, tag_hw[16]{}, tag_sc[16]{};
  hex_to_bytes(key_h, key, 32);
  hex_to_bytes(iv_h, iv, 12);
  hex_to_bytes(tag_h, exp_tag, 16);
  std::vector<uint8_t> aad(aad_len), pt(len), exp_ct(len), ct_hw(len), ct_sc(len), dec(len);
  if (aad_len > 0) hex_to_bytes(aad_h, aad.data(), aad_len);
  if (len > 0) {
    hex_to_bytes(pt_h, pt.data(), len);
    hex_to_bytes(ct_h, exp_ct.data(), len);
  }
  chk_g(bvm_aes256_gcm_encrypt(key, iv, aad.data(), aad_len, pt.data(), len, ct_hw.data(), tag_hw) == BVM_OK, name, fails);
  chk_g(bvm_aes256_gcm_encrypt_scalar(key, iv, aad.data(), aad_len, pt.data(), len, ct_sc.data(), tag_sc) == BVM_OK, name, fails);
  if (len > 0) {
    chk_g(std::memcmp(ct_hw.data(), exp_ct.data(), len) == 0, name, fails);
    chk_g(std::memcmp(ct_sc.data(), exp_ct.data(), len) == 0, name, fails);
  }
  chk_g(std::memcmp(tag_hw, exp_tag, 16) == 0, name, fails);
  chk_g(std::memcmp(tag_sc, exp_tag, 16) == 0, name, fails);
  chk_g(bvm_aes256_gcm_decrypt(key, iv, aad.data(), aad_len, ct_hw.data(), len, tag_hw, dec.data()) == BVM_OK, name, fails);
  if (len > 0) chk_g(std::memcmp(dec.data(), pt.data(), len) == 0, name, fails);
}

}  // namespace

int run_aes_gcm_tests() {
  int fails = 0;

  // NIST SP 800-38D Test Case 13 (empty plaintext)
  run_nist_vec("NIST-TC13-empty",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000", "", 0, "", 0, "",
    "530f8afbc74536b9a963b4f1c4cb738b", fails);

  // NIST SP 800-38D Test Case 14 (16B zero plaintext)
  run_nist_vec("NIST-TC14-16B",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000", "", 0,
    "00000000000000000000000000000000", 16,
    "cea7403d4d606b6e074ec5d3baf39d18",
    "d0d1c8a799996bf0265b98b5d48ab919", fails);

  // NIST SP 800-38D Test Case 15 (64B plaintext, no AAD)
  run_nist_vec("NIST-TC15-64B",
    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
    "cafebabefacedbaddecaf888", "", 0,
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", 64,
    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
    "b094dac5d93471bdec1a502270e3cc6c", fails);

  // NIST SP 800-38D Test Case 16 (60B plaintext + 20B AAD)
  run_nist_vec("NIST-TC16-60B-AAD",
    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
    "cafebabefacedbaddecaf888",
    "feedfacedeadbeeffeedfacedeadbeefabaddad2", 20,
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", 60,
    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
    "76fc6ece0f4e1768cddf8853bb2d551b", fails);

  // HW-vs-Scalar parity across unaligned lengths + 1-bit tamper rejection
  const size_t lens[] = {0, 1, 15, 16, 17, 31, 63, 64, 65, 128, 1025, 4097, 8192, 65536};
  uint8_t key[32]{}, iv[12]{}, aad[19]{};
  for (size_t i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(i * 7 + 3);
  for (size_t i = 0; i < 12; ++i) iv[i] = static_cast<uint8_t>(i * 11 + 5);
  for (size_t i = 0; i < 19; ++i) aad[i] = static_cast<uint8_t>(i + 0x30);
  for (size_t n : lens) {
    std::vector<uint8_t> pt(n), c1(n), c2(n), d1(n);
    for (size_t i = 0; i < n; ++i) pt[i] = static_cast<uint8_t>((i * 37 + 13) & 0xffu);
    uint8_t t1[16]{}, t2[16]{};
    bvm_aes256_gcm_encrypt(key, iv, aad, sizeof(aad), pt.data(), n, c1.data(), t1);
    bvm_aes256_gcm_encrypt_scalar(key, iv, aad, sizeof(aad), pt.data(), n, c2.data(), t2);
    if (n > 0) chk_g(std::memcmp(c1.data(), c2.data(), n) == 0, "hw==scalar ct", fails);
    chk_g(std::memcmp(t1, t2, 16) == 0, "hw==scalar tag", fails);
    uint8_t bad_t[16]{}; std::memcpy(bad_t, t1, 16); bad_t[0] ^= 1u;
    chk_g(bvm_aes256_gcm_decrypt(key, iv, aad, sizeof(aad), c1.data(), n, bad_t, d1.data()) == BVM_ERR_AUTH_FAIL, "tag tamper", fails);
  }

  // 3-Tier Root -> KEK -> DEK Envelope KMS + key version rotation
  const uint8_t root[32]{0x11, 0x22, 0x33, 0x44, 0x55};
  const char* msg = "sovereign-financial-secret-payload-9988";
  const size_t mlen = std::strlen(msg);
  std::vector<uint8_t> ct(mlen), dec(mlen);
  bvm_kms_envelope_t env1{}, env2{};
  chk_g(bvm_kms_envelope_seal(root, 1, "tenant-a", "audit-wal",
                              reinterpret_cast<const uint8_t*>(msg), mlen, ct.data(), &env1) == BVM_OK, "env seal", fails);
  chk_g(bvm_kms_envelope_open(root, "tenant-a", "audit-wal", &env1, ct.data(), mlen, dec.data()) == BVM_OK, "env open v1", fails);
  chk_g(std::memcmp(dec.data(), msg, mlen) == 0, "env roundtrip v1", fails);
  chk_g(bvm_kms_envelope_open(root, "tenant-b", "audit-wal", &env1, ct.data(), mlen, dec.data()) == BVM_ERR_AUTH_FAIL, "env tenant bind", fails);
  chk_g(bvm_kms_envelope_rewrap(root, 2, "tenant-a", "audit-wal", &env1, &env2) == BVM_OK, "env rewrap v2", fails);
  chk_g(env2.key_version == 2u, "env version 2", fails);
  std::memset(dec.data(), 0, mlen);
  chk_g(bvm_kms_envelope_open(root, "tenant-a", "audit-wal", &env2, ct.data(), mlen, dec.data()) == BVM_OK, "env open v2", fails);
  chk_g(std::memcmp(dec.data(), msg, mlen) == 0, "env roundtrip v2", fails);
  return fails;
}
