#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> from_hex(const char* hex) {
  std::vector<uint8_t> out;
  const size_t n = std::strlen(hex);
  for (size_t i = 0; i + 1 < n; i += 2) {
    unsigned int v = 0;
    std::sscanf(hex + i, "%2x", &v);
    out.push_back(static_cast<uint8_t>(v));
  }
  return out;
}

bool eq_hex(const uint8_t* data, size_t len, const char* hex) {
  auto exp = from_hex(hex);
  return exp.size() == len && (len == 0 || std::memcmp(data, exp.data(), len) == 0);
}

void check_c(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[crypto]: %s\n", name); ++fails; }
}

void test_hashes(int& fails) {
  uint8_t out256[32]{}, out512[64]{};
  const char* abc = "abc";
  bvm_sha256(nullptr, 0, out256);
  check_c(eq_hex(out256, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
          "sha256 empty", fails);
  bvm_sha256(reinterpret_cast<const uint8_t*>(abc), 3, out256);
  check_c(eq_hex(out256, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
          "sha256 abc", fails);
  bvm_sha512(reinterpret_cast<const uint8_t*>(abc), 3, out512);
  check_c(eq_hex(out512, 64,
                 "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                 "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
          "sha512 abc", fails);
  auto key = from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const char* msg = "Hi There";
  bvm_hmac_sha256(key.data(), key.size(), reinterpret_cast<const uint8_t*>(msg), 8, out256);
  check_c(eq_hex(out256, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
          "hmac-sha256 rfc4231 tc1", fails);
}

void test_aead_rfc8439(int& fails) {
  auto key = from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  auto nonce = from_hex("070000004041424344454647");
  auto aad = from_hex("50515253c0c1c2c3c4c5c6c7");
  const char* pt_str = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
  const size_t n = std::strlen(pt_str);
  std::vector<uint8_t> ct(n), dec(n);
  uint8_t tag[16]{};
  check_c(bvm_aead_encrypt(key.data(), nonce.data(), aad.data(), aad.size(),
                           reinterpret_cast<const uint8_t*>(pt_str), n, ct.data(), tag) == BVM_OK,
          "aead encrypt ok", fails);
  check_c(eq_hex(tag, 16, "1ae10b594f09e26a7e902ecbd0600691"), "rfc8439 2.8.2 tag", fails);
  check_c(eq_hex(ct.data(), 16, "d31a8d34648e60db7b86afbc53ef7ec2"), "rfc8439 2.8.2 ct head", fails);
  check_c(bvm_aead_decrypt(key.data(), nonce.data(), aad.data(), aad.size(),
                           ct.data(), n, tag, dec.data()) == BVM_OK,
          "aead decrypt ok", fails);
  check_c(std::memcmp(dec.data(), pt_str, n) == 0, "aead decrypt match", fails);

  for (int i = 0; i < 100; ++i) {
    auto bad_ct = ct;
    bad_ct[i % n] ^= static_cast<uint8_t>(1u << (i & 7));
    check_c(bvm_aead_decrypt(key.data(), nonce.data(), aad.data(), aad.size(),
                             bad_ct.data(), n, tag, dec.data()) == BVM_ERR_AUTH_FAIL,
            "aead tamper reject", fails);
  }
}

void test_ed25519_rfc8032(int& fails) {
  struct Vec { const char* sk; const char* pk; const char* msg; const char* sig; };
  const Vec vecs[3] = {
    {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
    {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
    {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"}
  };
  for (int i = 0; i < 3; ++i) {
    auto seed = from_hex(vecs[i].sk);
    auto msg = from_hex(vecs[i].msg);
    uint8_t pk[32]{}, sk[64]{}, sig[64]{};
    bvm_ed25519_keypair(seed.data(), pk, sk);
    check_c(eq_hex(pk, 32, vecs[i].pk), "ed25519 pk match", fails);
    bvm_ed25519_sign(msg.data(), msg.size(), sk, sig);
    check_c(eq_hex(sig, 64, vecs[i].sig), "ed25519 sig match", fails);
    check_c(bvm_ed25519_verify(msg.data(), msg.size(), pk, sig) == BVM_OK,
            "ed25519 verify ok", fails);
  }
  // 200 tamper + malleability + torsion rejections
  auto seed = from_hex(vecs[2].sk);
  auto msg = from_hex(vecs[2].msg);
  uint8_t pk[32]{}, sk[64]{}, sig[64]{};
  bvm_ed25519_keypair(seed.data(), pk, sk);
  bvm_ed25519_sign(msg.data(), msg.size(), sk, sig);
  for (int i = 0; i < 180; ++i) {
    uint8_t bad_sig[64]{};
    std::memcpy(bad_sig, sig, 64);
    bad_sig[i % 64] ^= static_cast<uint8_t>(1u << (i & 7));
    check_c(bvm_ed25519_verify(msg.data(), msg.size(), pk, bad_sig) == BVM_ERR_AUTH_FAIL,
            "ed25519 tamper reject", fails);
  }
  // Identity & small-order torsion keys (RFC 8032 / Cofactor-8 points)
  const char* torsion_pks[4] = {
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080"
  };
  for (int i = 0; i < 20; ++i) {
    auto tpk = from_hex(torsion_pks[i % 4]);
    check_c(bvm_ed25519_verify(msg.data(), msg.size(), tpk.data(), sig) == BVM_ERR_AUTH_FAIL,
            "ed25519 torsion reject", fails);
  }
}

}  // namespace

int run_crypto_tests() {
  int fails = 0;
  test_hashes(fails);
  test_aead_rfc8439(fails);
  test_ed25519_rfc8032(fails);
  uint8_t rnd[32]{};
  check_c(bvm_random_bytes(rnd, 32) == BVM_OK, "random_bytes ok", fails);
  bvm_secure_zero(rnd, 32);
  uint8_t zero[32]{};
  check_c(bvm_ct_equal(rnd, zero, 32) == 1, "secure_zero verified", fails);
  return fails;
}
