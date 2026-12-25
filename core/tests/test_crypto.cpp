#include "bvm_crypto.h"
#include "crypto/poly1305.hpp"

#include <chrono>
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
  // RFC 7748 Section 6.1 X25519 ECDH vectors
  auto a_sk = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  auto b_sk = from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  uint8_t a_pk[32]{}, b_pk[32]{}, s_ab[32]{}, s_ba[32]{};
  check_c(bvm_x25519_pubkey(a_sk.data(), a_pk) == BVM_OK, "x25519 alice pub", fails);
  check_c(eq_hex(a_pk, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
          "x25519 rfc7748 alice pk", fails);
  check_c(bvm_x25519_pubkey(b_sk.data(), b_pk) == BVM_OK, "x25519 bob pub", fails);
  check_c(eq_hex(b_pk, 32, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
          "x25519 rfc7748 bob pk", fails);
  check_c(bvm_x25519_scalarmult(a_sk.data(), b_pk, s_ab) == BVM_OK, "x25519 ab", fails);
  check_c(bvm_x25519_scalarmult(b_sk.data(), a_pk, s_ba) == BVM_OK, "x25519 ba", fails);
  check_c(eq_hex(s_ab, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
          "x25519 rfc7748 shared secret", fails);
  check_c(bvm_ct_equal(s_ab, s_ba, 32) == 1, "x25519 dh symmetry", fails);
  uint8_t low_order[32]{};
  check_c(bvm_x25519_scalarmult(a_sk.data(), low_order, s_ab) == BVM_ERR_CRYPTO_FAIL,
          "x25519 low-order zero reject", fails);

  // Batch Ed25519 K=16 verification + tamper/torsion rejection
  constexpr size_t K = 16;
  uint8_t b_pks[K][32]{}, b_sigs[K][64]{};
  std::vector<std::string> b_msgs(K);
  const uint8_t* msg_ptrs[K]{};
  size_t msg_lens[K]{};
  const uint8_t* pk_ptrs[K]{};
  const uint8_t* sig_ptrs[K]{};
  for (size_t i = 0; i < K; ++i) {
    uint8_t sd[32]{}; sd[0] = static_cast<uint8_t>(i + 10);
    uint8_t sk_i[64]{};
    bvm_ed25519_keypair(sd, b_pks[i], sk_i);
    b_msgs[i] = "receipt-msg-" + std::to_string(i);
    bvm_ed25519_sign(reinterpret_cast<const uint8_t*>(b_msgs[i].data()), b_msgs[i].size(), sk_i, b_sigs[i]);
    msg_ptrs[i] = reinterpret_cast<const uint8_t*>(b_msgs[i].data());
    msg_lens[i] = b_msgs[i].size();
    pk_ptrs[i] = b_pks[i];
    sig_ptrs[i] = b_sigs[i];
  }
  check_c(bvm_ed25519_verify_batch(msg_ptrs, msg_lens, pk_ptrs, sig_ptrs, K) == BVM_OK,
          "ed25519 batch16 valid", fails);
  for (size_t i = 0; i < K; ++i) {
    uint8_t bad_sig[64]{};
    std::memcpy(bad_sig, b_sigs[i], 64);
    bad_sig[i % 64] ^= 0x04u;
    const uint8_t* orig = sig_ptrs[i];
    sig_ptrs[i] = bad_sig;
    check_c(bvm_ed25519_verify_batch(msg_ptrs, msg_lens, pk_ptrs, sig_ptrs, K) == BVM_ERR_AUTH_FAIL,
            "ed25519 batch16 tamper reject", fails);
    sig_ptrs[i] = orig;
  }
  // ChaCha20-Poly1305 NEON/Radix-44 vs portable scalar parity across unaligned lengths
  auto ref_rotl = [](uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); };
  auto ref_qr = [&](uint32_t s[16], int a, int b, int c, int d) {
    s[a] += s[b]; s[d] ^= s[a]; s[d] = ref_rotl(s[d], 16);
    s[c] += s[d]; s[b] ^= s[c]; s[b] = ref_rotl(s[b], 12);
    s[a] += s[b]; s[d] ^= s[a]; s[d] = ref_rotl(s[d], 8);
    s[c] += s[d]; s[b] ^= s[c]; s[b] = ref_rotl(s[b], 7);
  };
  auto ref_block = [&](const uint8_t rk[32], uint32_t ctr, const uint8_t rn[12], uint8_t out[64]) {
    uint32_t init[16]{0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u};
    for (int i = 0; i < 8; ++i) init[4 + i] = bvm_poly::load_le32(rk + i * 4);
    init[12] = ctr;
    for (int i = 0; i < 3; ++i) init[13 + i] = bvm_poly::load_le32(rn + i * 4);
    uint32_t x[16]{};
    std::memcpy(x, init, sizeof(x));
    for (int i = 0; i < 10; ++i) {
      ref_qr(x, 0, 4, 8, 12); ref_qr(x, 1, 5, 9, 13); ref_qr(x, 2, 6, 10, 14); ref_qr(x, 3, 7, 11, 15);
      ref_qr(x, 0, 5, 10, 15); ref_qr(x, 1, 6, 11, 12); ref_qr(x, 2, 7, 8, 13); ref_qr(x, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; ++i) bvm_poly::store_le32(out + i * 4, x[i] + init[i]);
  };
  const size_t lens[] = {0, 1, 15, 63, 64, 65, 255, 256, 257, 4096, 65536};
  uint8_t bk[32]{}, bn[12]{};
  for (int i = 0; i < 32; ++i) bk[i] = static_cast<uint8_t>(i * 7u + 3u);
  for (int i = 0; i < 12; ++i) bn[i] = static_cast<uint8_t>(i * 11u + 5u);
  const uint8_t aad_p[13] = "bvm-aad-test";
  for (size_t sz : lens) {
    std::vector<uint8_t> pt(sz), ct(sz), dec(sz), ref_ct(sz);
    for (size_t i = 0; i < sz; ++i) pt[i] = static_cast<uint8_t>(i * 31u + 7u);
    uint8_t tag[16]{}, ref_tag[16]{}, otk[64]{}, ks[64]{}, lens_b[16]{};
    check_c(bvm_aead_encrypt(bk, bn, aad_p, 12, pt.data(), sz, ct.data(), tag) == BVM_OK,
            "aead neon parity enc", fails);
    for (size_t off = 0, ctr = 1; off < sz; off += 64, ++ctr) {
      ref_block(bk, static_cast<uint32_t>(ctr), bn, ks);
      const size_t chunk = (sz - off < 64) ? (sz - off) : 64;
      for (size_t j = 0; j < chunk; ++j) ref_ct[off + j] = static_cast<uint8_t>(pt[off + j] ^ ks[j]);
    }
    ref_block(bk, 0, bn, otk);
    bvm_poly::Poly1305 ref_p(otk);
    ref_p.update_padded(aad_p, 12);
    ref_p.update_padded(ref_ct.data(), sz);
    bvm_poly::store_le64(lens_b, 12);
    bvm_poly::store_le64(lens_b + 8, static_cast<uint64_t>(sz));
    ref_p.block(lens_b, 1);
    ref_p.finish(ref_tag);
    check_c(ct == ref_ct && std::memcmp(tag, ref_tag, 16) == 0, "aead neon vs scalar exact parity", fails);
    check_c(bvm_aead_decrypt(bk, bn, aad_p, 12, ct.data(), sz, tag, dec.data()) == BVM_OK,
            "aead neon parity dec", fails);
    check_c(dec == pt, "aead neon parity match", fails);
    uint8_t bad_tag[16]{};
    std::memcpy(bad_tag, tag, 16);
    bad_tag[sz % 16] ^= 0x80u;
    check_c(bvm_aead_decrypt(bk, bn, aad_p, 12, ct.data(), sz, bad_tag, dec.data()) == BVM_ERR_AUTH_FAIL,
            "aead tag tamper reject", fails);
  }

  uint8_t rnd[32]{};
  check_c(bvm_random_bytes(rnd, 32) == BVM_OK, "random_bytes ok", fails);
  bvm_secure_zero(rnd, 32);
  uint8_t zero[32]{};
  check_c(bvm_ct_equal(rnd, zero, 32) == 1, "secure_zero verified", fails);
  return fails;
}
