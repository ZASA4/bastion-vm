#include "bvm_hsm.h"
#include "bvm_aes_gcm.h"
#include "bvm_crypto.h"
#include "bvm_enclave_mem.h"

#include <cstring>

struct HsmSlot {
  uint8_t used;
  uint32_t key_id;
  uint32_t usage;
  uint8_t pub_pk[32];
  bvm_enclave_buf_t secret_buf;  // 64B Ed25519 sk or 32B AES-256 KEK in guard-paged mlock RAM
};

struct bvm_hsm_session {
  uint8_t master_seed[32];
  uint32_t counter;
  HsmSlot slots[BVM_HSM_MAX_KEYS];
};

namespace {

HsmSlot* find_slot(bvm_hsm_session_t* s, uint32_t key_id) {
  for (size_t i = 0; i < BVM_HSM_MAX_KEYS; ++i) {
    if (s->slots[i].used && s->slots[i].key_id == key_id) return &s->slots[i];
  }
  return nullptr;
}

int32_t enclave_open(const uint8_t pin_seed[32], bvm_hsm_session_t** out_sess) {
  if (!pin_seed || !out_sess) return BVM_ERR_INVALID_ARG;
  auto* s = new bvm_hsm_session();
  std::memcpy(s->master_seed, pin_seed, 32);
  *out_sess = s;
  return BVM_OK;
}

int32_t enclave_gen(bvm_hsm_session_t* s, uint32_t key_id, uint32_t usage, uint8_t out_pub_pk[32]) {
  if (!s || (usage != BVM_HSM_USAGE_SIGN_ONLY && usage != BVM_HSM_USAGE_WRAP_ONLY)) return BVM_ERR_INVALID_ARG;
  if (find_slot(s, key_id) != nullptr) return BVM_ERR_REPLAY_CONFLICT;
  HsmSlot* slot = nullptr;
  for (size_t i = 0; i < BVM_HSM_MAX_KEYS; ++i) {
    if (!s->slots[i].used) { slot = &s->slots[i]; break; }
  }
  if (!slot) return BVM_ERR_QUEUE_FULL;
  if (bvm_enclave_alloc(64u, &slot->secret_buf) != BVM_OK) return BVM_ERR_INTERNAL;
  uint8_t kmat[40]{}, seed[32]{};
  std::memcpy(kmat, s->master_seed, 32);
  std::memcpy(kmat + 32, &key_id, 4);
  const uint32_t ctr = ++s->counter;
  std::memcpy(kmat + 36, &ctr, 4);
  bvm_sha256(kmat, sizeof(kmat), seed);
  if (usage == BVM_HSM_USAGE_SIGN_ONLY) {
    uint8_t pk[32]{}, sk[64]{};
    bvm_ed25519_keypair(seed, pk, sk);
    std::memcpy(slot->secret_buf.ptr, sk, 64u);
    std::memcpy(slot->pub_pk, pk, 32u);
    if (out_pub_pk) std::memcpy(out_pub_pk, pk, 32u);
    bvm_secure_zero(sk, sizeof(sk));
  } else {
    std::memcpy(slot->secret_buf.ptr, seed, 32u);
    if (out_pub_pk) std::memset(out_pub_pk, 0, 32u);
  }
  bvm_secure_zero(kmat, sizeof(kmat));
  bvm_secure_zero(seed, sizeof(seed));
  slot->used = 1u;
  slot->key_id = key_id;
  slot->usage = usage;
  return BVM_OK;
}

int32_t enclave_sign(bvm_hsm_session_t* s, uint32_t key_id, const uint8_t* msg, size_t msg_len, uint8_t out_sig[64]) {
  if (!s || !out_sig || (msg_len > 0u && !msg)) return BVM_ERR_INVALID_ARG;
  HsmSlot* slot = find_slot(s, key_id);
  if (!slot) return BVM_ERR_NOT_FOUND;
  if (slot->usage != BVM_HSM_USAGE_SIGN_ONLY) return BVM_ERR_AUTH_FAIL;
  if (bvm_enclave_verify(&slot->secret_buf) != BVM_OK) return BVM_ERR_AUTH_FAIL;
  return bvm_ed25519_sign(msg, msg_len, static_cast<const uint8_t*>(slot->secret_buf.ptr), out_sig);
}

int32_t enclave_wrap(bvm_hsm_session_t* s, uint32_t kek_id, const uint8_t* dek, size_t dek_len,
                     const uint8_t nonce[12], bvm_hsm_wrapped_dek_t* out) {
  if (!s || !dek || !nonce || !out || dek_len == 0u || dek_len > BVM_HSM_MAX_DEK_BYTES) return BVM_ERR_INVALID_ARG;
  HsmSlot* slot = find_slot(s, kek_id);
  if (!slot) return BVM_ERR_NOT_FOUND;
  if (slot->usage != BVM_HSM_USAGE_WRAP_ONLY) return BVM_ERR_AUTH_FAIL;
  if (bvm_enclave_verify(&slot->secret_buf) != BVM_OK) return BVM_ERR_AUTH_FAIL;
  std::memset(out, 0, sizeof(*out));
  out->kek_id = kek_id;
  out->dek_len = dek_len;
  std::memcpy(out->nonce, nonce, 12);
  uint8_t aad[4]{};
  std::memcpy(aad, &kek_id, 4);
  return bvm_aes256_gcm_encrypt(static_cast<const uint8_t*>(slot->secret_buf.ptr), nonce,
                                aad, sizeof(aad), dek, dek_len, out->ciphertext, out->tag);
}

int32_t enclave_unwrap(bvm_hsm_session_t* s, const bvm_hsm_wrapped_dek_t* w,
                       uint8_t* out_dek, size_t out_cap, size_t* out_len) {
  if (!s || !w || !out_dek || !out_len || w->dek_len == 0u || w->dek_len > BVM_HSM_MAX_DEK_BYTES ||
      w->dek_len > out_cap) return BVM_ERR_INVALID_ARG;
  HsmSlot* slot = find_slot(s, w->kek_id);
  if (!slot) return BVM_ERR_NOT_FOUND;
  if (slot->usage != BVM_HSM_USAGE_WRAP_ONLY) return BVM_ERR_AUTH_FAIL;
  if (bvm_enclave_verify(&slot->secret_buf) != BVM_OK) return BVM_ERR_AUTH_FAIL;
  uint8_t aad[4]{};
  std::memcpy(aad, &w->kek_id, 4);
  const int32_t rc = bvm_aes256_gcm_decrypt(static_cast<const uint8_t*>(slot->secret_buf.ptr), w->nonce,
                                            aad, sizeof(aad), w->ciphertext, w->dek_len, w->tag, out_dek);
  if (rc == BVM_OK) *out_len = w->dek_len;
  return rc;
}

void enclave_zeroize(bvm_hsm_session_t* s) {
  if (!s) return;
  for (size_t i = 0; i < BVM_HSM_MAX_KEYS; ++i) {
    if (s->slots[i].used) {
      bvm_enclave_free(&s->slots[i].secret_buf);
      bvm_secure_zero(s->slots[i].pub_pk, 32);
      s->slots[i].used = 0u;
    }
  }
  bvm_secure_zero(s->master_seed, 32);
  delete s;
}

const bvm_hsm_vtable_t kDefaultVtable = {
  enclave_open, enclave_gen, enclave_sign, enclave_wrap, enclave_unwrap, enclave_zeroize
};

}  // namespace

extern "C" {

BVM_API const bvm_hsm_vtable_t* bvm_hsm_default_vtable(void) { return &kDefaultVtable; }

BVM_API int32_t bvm_hsm_open(const uint8_t pin_seed[32], bvm_hsm_session_t** out_sess) {
  return enclave_open(pin_seed, out_sess);
}

BVM_API int32_t bvm_hsm_generate_key(bvm_hsm_session_t* s, uint32_t key_id, uint32_t usage, uint8_t pk[32]) {
  return enclave_gen(s, key_id, usage, pk);
}

BVM_API int32_t bvm_hsm_sign(bvm_hsm_session_t* s, uint32_t key_id, const uint8_t* msg, size_t n, uint8_t sig[64]) {
  return enclave_sign(s, key_id, msg, n, sig);
}

BVM_API int32_t bvm_hsm_wrap_dek(bvm_hsm_session_t* s, uint32_t kek_id, const uint8_t* dek, size_t n,
                                 const uint8_t nonce[12], bvm_hsm_wrapped_dek_t* out) {
  return enclave_wrap(s, kek_id, dek, n, nonce, out);
}

BVM_API int32_t bvm_hsm_unwrap_dek(bvm_hsm_session_t* s, const bvm_hsm_wrapped_dek_t* w,
                                   uint8_t* out_dek, size_t cap, size_t* out_len) {
  return enclave_unwrap(s, w, out_dek, cap, out_len);
}

BVM_API int32_t bvm_hsm_rewrap_dek(bvm_hsm_session_t* s, const bvm_hsm_wrapped_dek_t* old_w,
                                   uint32_t new_kek_id, const uint8_t new_nonce[12],
                                   bvm_hsm_wrapped_dek_t* out_new) {
  if (!s || !old_w || !new_nonce || !out_new) return BVM_ERR_INVALID_ARG;
  uint8_t tmp_dek[BVM_HSM_MAX_DEK_BYTES]{};
  size_t dlen = 0u;
  int32_t rc = enclave_unwrap(s, old_w, tmp_dek, sizeof(tmp_dek), &dlen);
  if (rc == BVM_OK) {
    rc = enclave_wrap(s, new_kek_id, tmp_dek, dlen, new_nonce, out_new);
  }
  bvm_secure_zero(tmp_dek, sizeof(tmp_dek));
  return rc;
}

BVM_API void bvm_hsm_close(bvm_hsm_session_t* s) { enclave_zeroize(s); }

}  // extern "C"
