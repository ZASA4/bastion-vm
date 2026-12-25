#include "bvm_pqc.h"
#include "bvm_crypto.h"

#include <cstring>

namespace {

void hybrid_combine(const uint8_t x_ss[32], const uint8_t pq_ss[32],
                    const uint8_t x_ct[32], const uint8_t x_pk[32], uint8_t out_ss[32]) {
  uint8_t buf[128]{};
  std::memcpy(buf + 0, x_ss, 32);
  std::memcpy(buf + 32, pq_ss, 32);
  std::memcpy(buf + 64, x_ct, 32);
  std::memcpy(buf + 96, x_pk, 32);
  bvm_sha3_256(buf, sizeof(buf), out_ss);
  bvm_secure_zero(buf, sizeof(buf));
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_hybrid_kem_keygen(uint8_t pk[BVM_HYBRID_KEM_PK_BYTES],
                                      uint8_t sk[BVM_HYBRID_KEM_SK_BYTES]) {
  if (pk == nullptr || sk == nullptr) return BVM_ERR_INVALID_ARG;
  if (bvm_random_bytes(sk, 32u) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  if (bvm_x25519_pubkey(sk, pk) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  return bvm_mlkem768_keygen(pk + 32u, sk + 32u);
}

BVM_API int32_t bvm_hybrid_kem_encaps(const uint8_t pk[BVM_HYBRID_KEM_PK_BYTES],
                                      uint8_t ct[BVM_HYBRID_KEM_CT_BYTES],
                                      uint8_t ss[BVM_HYBRID_KEM_SS_BYTES]) {
  if (pk == nullptr || ct == nullptr || ss == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t eph_sk[32]{}, x_ss[32]{}, pq_ss[32]{};
  if (bvm_random_bytes(eph_sk, 32u) != BVM_OK) return BVM_ERR_CRYPTO_FAIL;
  int32_t rc = bvm_x25519_pubkey(eph_sk, ct);
  if (rc == BVM_OK) rc = bvm_x25519_scalarmult(eph_sk, pk, x_ss);
  if (rc == BVM_OK) rc = bvm_mlkem768_encaps(pk + 32u, ct + 32u, pq_ss);
  if (rc == BVM_OK) hybrid_combine(x_ss, pq_ss, ct, pk, ss);
  bvm_secure_zero(eph_sk, sizeof(eph_sk));
  bvm_secure_zero(x_ss, sizeof(x_ss));
  bvm_secure_zero(pq_ss, sizeof(pq_ss));
  return rc;
}

BVM_API int32_t bvm_hybrid_kem_decaps(const uint8_t ct[BVM_HYBRID_KEM_CT_BYTES],
                                      const uint8_t sk[BVM_HYBRID_KEM_SK_BYTES],
                                      const uint8_t pk[BVM_HYBRID_KEM_PK_BYTES],
                                      uint8_t ss[BVM_HYBRID_KEM_SS_BYTES]) {
  if (ct == nullptr || sk == nullptr || pk == nullptr || ss == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t x_ss[32]{}, pq_ss[32]{};
  int32_t rc = bvm_x25519_scalarmult(sk, ct, x_ss);
  if (rc == BVM_OK) rc = bvm_mlkem768_decaps(ct + 32u, sk + 32u, pq_ss);
  if (rc == BVM_OK) hybrid_combine(x_ss, pq_ss, ct, pk, ss);
  bvm_secure_zero(x_ss, sizeof(x_ss));
  bvm_secure_zero(pq_ss, sizeof(pq_ss));
  return rc;
}

}  // extern "C"
