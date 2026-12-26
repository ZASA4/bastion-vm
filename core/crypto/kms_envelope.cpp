#include "bvm_aes_gcm.h"
#include "bvm_crypto.h"
#include "bvm_kms.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

std::string build_aad(const char* tenant_id, uint32_t key_version, const char* purpose) {
  std::string s;
  s.reserve(128);
  s += tenant_id ? tenant_id : "";
  s += '|';
  char vb[16]{};
  std::snprintf(vb, sizeof(vb), "%u", key_version);
  s += vb;
  s += '|';
  s += purpose ? purpose : "";
  return s;
}

void derive_kek(const uint8_t root_key[32], uint32_t version, const char* tenant_id, uint8_t out_kek[32]) {
  uint8_t prk[32]{};
  bvm_hkdf_extract(nullptr, 0, root_key, 32, prk);
  const std::string info = "bvm-kek-v1|" + build_aad(tenant_id, version, "wrap");
  bvm_hkdf_expand(prk, reinterpret_cast<const uint8_t*>(info.data()), info.size(), out_kek, 32);
  bvm_secure_zero(prk, sizeof(prk));
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_kms_envelope_seal(const uint8_t root_key[32],
                                      uint32_t key_version,
                                      const char* tenant_id,
                                      const char* purpose,
                                      const uint8_t* pt, size_t len,
                                      uint8_t* ct,
                                      bvm_kms_envelope_t* out_env) {
  if (!root_key || !tenant_id || !purpose || !out_env || (len > 0 && (!pt || !ct))) {
    return BVM_ERR_INVALID_ARG;
  }
  std::memset(out_env, 0, sizeof(*out_env));
  out_env->key_version = key_version;

  uint8_t kek[32]{}, dek[32]{};
  derive_kek(root_key, key_version, tenant_id, kek);
  if (bvm_random_bytes(dek, 32) != BVM_OK ||
      bvm_random_bytes(out_env->kek_iv, 12) != BVM_OK ||
      bvm_random_bytes(out_env->data_iv, 12) != BVM_OK) {
    bvm_secure_zero(kek, sizeof(kek));
    bvm_secure_zero(dek, sizeof(dek));
    return BVM_ERR_CRYPTO_FAIL;
  }

  const std::string aad = build_aad(tenant_id, 0u, purpose);
  const uint8_t* aad_p = reinterpret_cast<const uint8_t*>(aad.data());
  const std::string wrap_aad = build_aad(tenant_id, key_version, "dek-wrap");
  const uint8_t* waad_p = reinterpret_cast<const uint8_t*>(wrap_aad.data());
  int32_t rc = bvm_aes256_gcm_encrypt(kek, out_env->kek_iv, waad_p, wrap_aad.size(),
                                      dek, 32, out_env->wrapped_dek, out_env->kek_tag);
  if (rc == BVM_OK) {
    rc = bvm_aes256_gcm_encrypt(dek, out_env->data_iv, aad_p, aad.size(),
                                pt, len, ct, out_env->data_tag);
  }
  bvm_secure_zero(kek, sizeof(kek));
  bvm_secure_zero(dek, sizeof(dek));
  return rc;
}

BVM_API int32_t bvm_kms_envelope_open(const uint8_t root_key[32],
                                      const char* tenant_id,
                                      const char* purpose,
                                      const bvm_kms_envelope_t* env,
                                      const uint8_t* ct, size_t len,
                                      uint8_t* pt) {
  if (!root_key || !tenant_id || !purpose || !env || (len > 0 && (!ct || !pt))) {
    return BVM_ERR_INVALID_ARG;
  }
  uint8_t kek[32]{}, dek[32]{};
  derive_kek(root_key, env->key_version, tenant_id, kek);
  const std::string aad = build_aad(tenant_id, 0u, purpose);
  const uint8_t* aad_p = reinterpret_cast<const uint8_t*>(aad.data());
  const std::string wrap_aad = build_aad(tenant_id, env->key_version, "dek-wrap");
  const uint8_t* waad_p = reinterpret_cast<const uint8_t*>(wrap_aad.data());

  int32_t rc = bvm_aes256_gcm_decrypt(kek, env->kek_iv, waad_p, wrap_aad.size(),
                                      env->wrapped_dek, 32, env->kek_tag, dek);
  bvm_secure_zero(kek, sizeof(kek));
  if (rc != BVM_OK) {
    bvm_secure_zero(dek, sizeof(dek));
    return rc;
  }
  rc = bvm_aes256_gcm_decrypt(dek, env->data_iv, aad_p, aad.size(),
                              ct, len, env->data_tag, pt);
  bvm_secure_zero(dek, sizeof(dek));
  return rc;
}

BVM_API int32_t bvm_kms_envelope_rewrap(const uint8_t root_key[32],
                                        uint32_t new_key_version,
                                        const char* tenant_id,
                                        const char* purpose,
                                        const bvm_kms_envelope_t* old_env,
                                        bvm_kms_envelope_t* new_env) {
  if (!root_key || !tenant_id || !purpose || !old_env || !new_env) return BVM_ERR_INVALID_ARG;
  uint8_t old_kek[32]{}, new_kek[32]{}, dek[32]{};
  derive_kek(root_key, old_env->key_version, tenant_id, old_kek);
  const std::string old_aad = build_aad(tenant_id, old_env->key_version, "dek-wrap");
  int32_t rc = bvm_aes256_gcm_decrypt(old_kek, old_env->kek_iv,
                                      reinterpret_cast<const uint8_t*>(old_aad.data()), old_aad.size(),
                                      old_env->wrapped_dek, 32, old_env->kek_tag, dek);
  bvm_secure_zero(old_kek, sizeof(old_kek));
  if (rc != BVM_OK) {
    bvm_secure_zero(dek, sizeof(dek));
    return rc;
  }
  std::memset(new_env, 0, sizeof(*new_env));
  new_env->key_version = new_key_version;
  std::memcpy(new_env->data_iv, old_env->data_iv, 12);
  std::memcpy(new_env->data_tag, old_env->data_tag, 16);
  derive_kek(root_key, new_key_version, tenant_id, new_kek);
  rc = bvm_random_bytes(new_env->kek_iv, 12);
  if (rc == BVM_OK) {
    const std::string new_aad = build_aad(tenant_id, new_key_version, "dek-wrap");
    rc = bvm_aes256_gcm_encrypt(new_kek, new_env->kek_iv,
                                reinterpret_cast<const uint8_t*>(new_aad.data()), new_aad.size(),
                                dek, 32, new_env->wrapped_dek, new_env->kek_tag);
  }
  bvm_secure_zero(new_kek, sizeof(new_kek));
  bvm_secure_zero(dek, sizeof(dek));
  return rc;
}

}  // extern "C"
