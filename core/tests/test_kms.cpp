#include "bvm_kms.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

std::vector<uint8_t> hex_to_bytes(const char* hex) {
  std::vector<uint8_t> out;
  const size_t n = std::strlen(hex);
  for (size_t i = 0; i + 1 < n; i += 2) {
    unsigned int v = 0;
    std::sscanf(hex + i, "%2x", &v);
    out.push_back(static_cast<uint8_t>(v));
  }
  return out;
}

bool eq_hex_k(const uint8_t* d, size_t n, const char* hex) {
  auto e = hex_to_bytes(hex);
  return e.size() == n && (n == 0 || std::memcmp(d, e.data(), n) == 0);
}

void check_k(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[kms]: %s\n", name); ++fails; }
}

void test_hkdf_rfc5869(int& fails) {
  // TC1
  std::vector<uint8_t> ikm1(22, 0x0b), salt1(13), info1(10);
  for (size_t i = 0; i < salt1.size(); ++i) salt1[i] = static_cast<uint8_t>(i);
  for (size_t i = 0; i < info1.size(); ++i) info1[i] = static_cast<uint8_t>(0xf0 + i);
  uint8_t prk[32]{}, okm1[42]{};
  bvm_hkdf_extract(salt1.data(), salt1.size(), ikm1.data(), ikm1.size(), prk);
  check_k(eq_hex_k(prk, 32, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
          "rfc5869 tc1 prk", fails);
  bvm_hkdf_expand(prk, info1.data(), info1.size(), okm1, sizeof(okm1));
  check_k(eq_hex_k(okm1, 42,
                   "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
          "rfc5869 tc1 okm", fails);

  // TC2 (long inputs/outputs)
  std::vector<uint8_t> ikm2(80), salt2(80), info2(80);
  for (size_t i = 0; i < 80; ++i) {
    ikm2[i] = static_cast<uint8_t>(i);
    salt2[i] = static_cast<uint8_t>(0x60 + i);
    info2[i] = static_cast<uint8_t>(0xb0 + i);
  }
  uint8_t okm2[82]{};
  bvm_hkdf_extract(salt2.data(), salt2.size(), ikm2.data(), ikm2.size(), prk);
  bvm_hkdf_expand(prk, info2.data(), info2.size(), okm2, sizeof(okm2));
  check_k(eq_hex_k(okm2, 82,
                   "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                   "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                   "cc30c58179ec3e87c14c01d5c1f3434f1d87"),
          "rfc5869 tc2 okm", fails);

  // TC3 (zero-length salt and info)
  uint8_t okm3[42]{};
  bvm_hkdf_extract(nullptr, 0, ikm1.data(), ikm1.size(), prk);
  check_k(eq_hex_k(prk, 32, "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"),
          "rfc5869 tc3 prk", fails);
  bvm_hkdf_expand(prk, nullptr, 0, okm3, sizeof(okm3));
  check_k(eq_hex_k(okm3, 42,
                   "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
          "rfc5869 tc3 okm", fails);
}

void test_shamir_all_subsets(int& fails) {
  uint8_t secret[32]{}, seed[32]{};
  for (int i = 0; i < 32; ++i) { secret[i] = static_cast<uint8_t>(0xa0 + i); seed[i] = static_cast<uint8_t>(i * 7 + 3); }
  bvm_shamir_share_t shares[5]{};
  check_k(bvm_shamir_split(secret, 3, 5, seed, shares) == BVM_OK, "shamir 3-of-5 split", fails);

  // Verify every subset of 3 out of 5 = C(5,3) = 10 reconstructs exact secret.
  int tested = 0;
  for (int i = 0; i < 5; ++i) {
    for (int j = i + 1; j < 5; ++j) {
      for (int k = j + 1; k < 5; ++k) {
        bvm_shamir_share_t sub[3] = {shares[i], shares[j], shares[k]};
        uint8_t rec[32]{};
        check_k(bvm_shamir_combine(sub, 3, rec) == BVM_OK, "shamir combine 3", fails);
        check_k(std::memcmp(rec, secret, 32) == 0, "shamir exact recovery", fails);
        ++tested;
      }
    }
  }
  check_k(tested == 10, "shamir 10 subsets tested", fails);

  // 2 shares must NOT recover the secret.
  bvm_shamir_share_t sub2[2] = {shares[0], shares[1]};
  uint8_t bad[32]{};
  bvm_shamir_combine(sub2, 2, bad);
  check_k(std::memcmp(bad, secret, 32) != 0, "shamir 2 shares reveal no secret", fails);
}

void test_kms_lifecycle(int& fails) {
  uint8_t root[32]{}, seed[32]{};
  root[0] = 0x55; root[31] = 0xaa; seed[0] = 0x77;
  bvm_shamir_share_t shares[5]{};
  bvm_kms_t* kms = bvm_kms_create();
  check_k(bvm_kms_init_shamir(kms, root, 3, 5, seed, shares) == BVM_OK, "kms init shamir", fails);
  check_k(bvm_kms_is_sealed(kms) == 0, "kms initially unsealed", fails);

  const uint8_t msg[5] = {'h', 'e', 'l', 'l', 'o'};
  char kid1[16]{}, kid2[16]{};
  uint8_t sig1[64]{}, sig2[64]{}, dkey[32]{};
  check_k(bvm_kms_sign(kms, msg, 5, kid1, sig1) == BVM_OK, "kms sign v1", fails);
  check_k(std::strcmp(kid1, "v1") == 0, "kms active kid v1", fails);

  // Seal -> wipes root key & blocks all operations.
  check_k(bvm_kms_seal(kms) == BVM_OK, "kms seal", fails);
  check_k(bvm_kms_is_sealed(kms) == 1, "kms is sealed", fails);
  check_k(bvm_kms_derive_key(kms, nullptr, 0, dkey) == BVM_ERR_SEALED, "sealed blocks derive", fails);
  check_k(bvm_kms_sign(kms, msg, 5, kid2, sig2) == BVM_ERR_SEALED, "sealed blocks sign", fails);
  check_k(bvm_kms_verify(kms, kid1, msg, 5, sig1) == BVM_ERR_SEALED, "sealed blocks verify", fails);

  // 2 shares remain sealed.
  check_k(bvm_kms_unseal_share(kms, &shares[1]) == BVM_ERR_REQUIRE_APPROVAL, "unseal share 1/3", fails);
  check_k(bvm_kms_unseal_share(kms, &shares[3]) == BVM_ERR_REQUIRE_APPROVAL, "unseal share 2/3", fails);
  check_k(bvm_kms_unseal_share(kms, &shares[3]) == BVM_ERR_INVALID_ARG, "duplicate share rejected", fails);
  check_k(bvm_kms_unseal_share(kms, &shares[4]) == BVM_OK, "unseal share 3/3 ok", fails);
  check_k(bvm_kms_is_sealed(kms) == 0, "kms unsealed", fails);

  // Zero-downtime rotation: old v1 still verifies while new signatures use v2.
  check_k(bvm_kms_rotate(kms, "v2") == BVM_OK, "kms rotate v2", fails);
  check_k(bvm_kms_sign(kms, msg, 5, kid2, sig2) == BVM_OK, "kms sign v2", fails);
  check_k(std::strcmp(kid2, "v2") == 0, "kms active kid v2", fails);
  check_k(bvm_kms_verify(kms, "v1", msg, 5, sig1) == BVM_OK, "grace v1 still verifies", fails);
  check_k(bvm_kms_verify(kms, "v2", msg, 5, sig2) == BVM_OK, "v2 verifies", fails);

  // Revocation (KRL).
  check_k(bvm_kms_revoke(kms, "v1") == BVM_OK, "kms revoke v1", fails);
  check_k(bvm_kms_verify(kms, "v1", msg, 5, sig1) == BVM_ERR_REVOKED, "revoked v1 rejected", fails);
  check_k(bvm_kms_rotate(kms, "v1") == BVM_ERR_REVOKED, "cannot re-activate revoked kid", fails);
  check_k(bvm_kms_verify(kms, "v2", msg, 5, sig2) == BVM_OK, "v2 unaffected", fails);

  bvm_kms_destroy(kms);
}

}  // namespace

int run_kms_tests() {
  int fails = 0;
  test_hkdf_rfc5869(fails);
  test_shamir_all_subsets(fails);
  test_kms_lifecycle(fails);
  return fails;
}
