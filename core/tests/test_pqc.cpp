#include "bvm_pqc.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

std::vector<uint8_t> from_hex_p(const char* hex) {
  std::vector<uint8_t> out;
  const size_t n = std::strlen(hex);
  for (size_t i = 0; i + 1 < n; i += 2) {
    unsigned int v = 0;
    std::sscanf(hex + i, "%2x", &v);
    out.push_back(static_cast<uint8_t>(v));
  }
  return out;
}

bool eq_hex_p(const uint8_t* data, size_t len, const char* hex) {
  auto exp = from_hex_p(hex);
  return exp.size() == len && (len == 0 || std::memcmp(data, exp.data(), len) == 0);
}

void check_p(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[pqc]: %s\n", name); ++fails; }
}

void test_fips202_vectors(int& fails) {
  const uint8_t* abc = reinterpret_cast<const uint8_t*>("abc");
  uint8_t out32[32]{}, out64[64]{};

  check_p(bvm_sha3_256(nullptr, 0, out32) == BVM_OK, "sha3-256 empty ok", fails);
  check_p(eq_hex_p(out32, 32, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
          "sha3-256 empty", fails);
  check_p(bvm_sha3_256(abc, 3, out32) == BVM_OK, "sha3-256 abc ok", fails);
  check_p(eq_hex_p(out32, 32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
          "sha3-256 abc", fails);

  check_p(bvm_sha3_512(nullptr, 0, out64) == BVM_OK, "sha3-512 empty ok", fails);
  check_p(eq_hex_p(out64, 64,
                   "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
                   "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"),
          "sha3-512 empty", fails);
  check_p(bvm_sha3_512(abc, 3, out64) == BVM_OK, "sha3-512 abc ok", fails);
  check_p(eq_hex_p(out64, 64,
                   "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                   "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
          "sha3-512 abc", fails);

  check_p(bvm_shake128(nullptr, 0, out32, 32) == BVM_OK, "shake128 empty ok", fails);
  check_p(eq_hex_p(out32, 32, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
          "shake128 empty", fails);
  check_p(bvm_shake128(abc, 3, out32, 32) == BVM_OK, "shake128 abc ok", fails);
  check_p(eq_hex_p(out32, 32, "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"),
          "shake128 abc", fails);

  check_p(bvm_shake256(nullptr, 0, out64, 64) == BVM_OK, "shake256 empty ok", fails);
  check_p(eq_hex_p(out64, 64,
                   "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                   "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"),
          "shake256 empty", fails);
  check_p(bvm_shake256(abc, 3, out32, 32) == BVM_OK, "shake256 abc ok", fails);
  check_p(eq_hex_p(out32, 32, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"),
          "shake256 abc", fails);
}

void test_mlkem768_and_hybrid(int& fails) {
  std::vector<uint8_t> pk(BVM_MLKEM768_PK_BYTES), sk(BVM_MLKEM768_SK_BYTES);
  std::vector<uint8_t> ct(BVM_MLKEM768_CT_BYTES), bad_ct(BVM_MLKEM768_CT_BYTES);
  uint8_t ss_enc[32]{}, ss_dec[32]{}, ss_rej1[32]{}, ss_rej2[32]{};

  for (int i = 0; i < 64; ++i) {
    uint8_t kg_coins[64]{}, enc_coins[32]{};
    kg_coins[0] = static_cast<uint8_t>(i);
    kg_coins[32] = static_cast<uint8_t>(i ^ 0x5au);
    enc_coins[0] = static_cast<uint8_t>(i + 7);
    check_p(bvm_mlkem768_keygen_derand(kg_coins, pk.data(), sk.data()) == BVM_OK, "mlkem keygen", fails);
    check_p(bvm_mlkem768_encaps_derand(pk.data(), enc_coins, ct.data(), ss_enc) == BVM_OK, "mlkem encaps", fails);
    check_p(bvm_mlkem768_decaps(ct.data(), sk.data(), ss_dec) == BVM_OK, "mlkem decaps", fails);
    check_p(bvm_ct_equal(ss_enc, ss_dec, 32) == 1, "mlkem ss match", fails);

    // 1-bit ciphertext mutation triggers deterministic implicit rejection (zero error oracle).
    bad_ct = ct;
    bad_ct[static_cast<size_t>(i * 13) % bad_ct.size()] ^= static_cast<uint8_t>(1u << (i & 7));
    check_p(bvm_mlkem768_decaps(bad_ct.data(), sk.data(), ss_rej1) == BVM_OK, "mlkem implicit ok", fails);
    check_p(bvm_mlkem768_decaps(bad_ct.data(), sk.data(), ss_rej2) == BVM_OK, "mlkem implicit det", fails);
    check_p(bvm_ct_equal(ss_enc, ss_rej1, 32) == 0, "mlkem implicit differs", fails);
    check_p(bvm_ct_equal(ss_rej1, ss_rej2, 32) == 1, "mlkem implicit deterministic", fails);
  }

  // Hybrid X25519 + ML-KEM-768 KEM round-trips (64 iterations)
  std::vector<uint8_t> hpk(BVM_HYBRID_KEM_PK_BYTES), hsk(BVM_HYBRID_KEM_SK_BYTES);
  std::vector<uint8_t> hct(BVM_HYBRID_KEM_CT_BYTES), hbad(BVM_HYBRID_KEM_CT_BYTES);
  for (int i = 0; i < 64; ++i) {
    check_p(bvm_hybrid_kem_keygen(hpk.data(), hsk.data()) == BVM_OK, "hybrid keygen", fails);
    check_p(bvm_hybrid_kem_encaps(hpk.data(), hct.data(), ss_enc) == BVM_OK, "hybrid encaps", fails);
    check_p(bvm_hybrid_kem_decaps(hct.data(), hsk.data(), hpk.data(), ss_dec) == BVM_OK, "hybrid decaps", fails);
    check_p(bvm_ct_equal(ss_enc, ss_dec, 32) == 1, "hybrid ss match", fails);
    hbad = hct;
    hbad[32u + (static_cast<size_t>(i * 11) % BVM_MLKEM768_CT_BYTES)] ^= 0x01u;
    check_p(bvm_hybrid_kem_decaps(hbad.data(), hsk.data(), hpk.data(), ss_rej1) == BVM_OK, "hybrid rej ok", fails);
    check_p(bvm_ct_equal(ss_enc, ss_rej1, 32) == 0, "hybrid rej differs", fails);
  }

  // Invalid modulus in pk must be rejected per FIPS 203 encapsulation check.
  pk[0] = 0xffu; pk[1] = 0x0fu;
  check_p(bvm_mlkem768_encaps(pk.data(), ct.data(), ss_enc) == BVM_ERR_CRYPTO_FAIL, "pk modulus check", fails);
}

}  // namespace

int run_pqc_tests() {
  int fails = 0;
  test_fips202_vectors(fails);
  test_mlkem768_and_hybrid(fails);
  return fails;
}
