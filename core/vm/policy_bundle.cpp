#include "bvm_bundle.h"

#include <atomic>
#include <cstring>
#include <mutex>
#include <shared_mutex>
#include <vector>

struct bvm_bundle_store {
  uint8_t trusted_pk[32]{};
  mutable std::shared_mutex mu;
  bvm_program_t active_prog{};
  std::atomic<uint64_t> active_version{0};
  std::atomic<bool> has_policy{false};
};

namespace {

void append_u32(std::vector<uint8_t>& buf, uint32_t v) {
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xffu));
}

void append_u64(std::vector<uint8_t>& buf, uint64_t v) {
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xffu));
}

void compute_bundle_digest(const bvm_policy_bundle_t* b, uint8_t out[32]) {
  std::vector<uint8_t> ser;
  ser.reserve(128 + b->program.code_len * 12 + b->program.str_used);
  append_u32(ser, b->magic);
  append_u64(ser, b->bundle_version);
  append_u64(ser, b->issued_epoch);
  ser.insert(ser.end(), b->tenant_id, b->tenant_id + 32);
  append_u32(ser, b->program.magic);
  append_u32(ser, b->program.version);
  append_u32(ser, b->program.rule_count);
  append_u32(ser, b->program.code_len);
  append_u32(ser, b->program.str_used);
  for (uint32_t i = 0; i < b->program.code_len; ++i) {
    const bvm_insn_t& ins = b->program.code[i];
    ser.push_back(ins.op);
    ser.push_back(ins.dst);
    ser.push_back(ins.a);
    ser.push_back(ins.b);
    append_u64(ser, static_cast<uint64_t>(ins.imm));
  }
  if (b->program.str_used > 0) {
    const uint8_t* sp = reinterpret_cast<const uint8_t*>(b->program.str_pool);
    ser.insert(ser.end(), sp, sp + b->program.str_used);
  }
  bvm_sha256(ser.data(), ser.size(), out);
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_bundle_sign(const bvm_program_t* prog,
                                uint64_t bundle_version,
                                uint64_t issued_epoch,
                                const char* tenant_id,
                                const uint8_t sk[64],
                                bvm_policy_bundle_t* out) {
  if (prog == nullptr || sk == nullptr || out == nullptr || bundle_version == 0) {
    return BVM_ERR_INVALID_ARG;
  }
  if (bvm_validate_program(prog) != BVM_OK) return BVM_ERR_BAD_BYTECODE;
  std::memset(out, 0, sizeof(*out));
  out->magic = BVM_BUNDLE_MAGIC;
  out->bundle_version = bundle_version;
  out->issued_epoch = issued_epoch;
  if (tenant_id != nullptr) {
    const size_t n = std::strlen(tenant_id);
    const size_t copy_n = n < 31 ? n : 31;
    if (copy_n > 0) std::memcpy(out->tenant_id, tenant_id, copy_n);
  }
  out->program = *prog;
  std::memcpy(out->signer_pk, sk + 32, 32);
  compute_bundle_digest(out, out->digest);
  return bvm_ed25519_sign(out->digest, 32, sk, out->signature);
}

BVM_API int32_t bvm_bundle_verify(const bvm_policy_bundle_t* bundle,
                                  const uint8_t trusted_pk[32]) {
  if (bundle == nullptr || trusted_pk == nullptr) return BVM_ERR_INVALID_ARG;
  if (bundle->magic != BVM_BUNDLE_MAGIC || bundle->bundle_version == 0) {
    return BVM_ERR_AUTH_FAIL;
  }
  if (!bvm_ct_equal(bundle->signer_pk, trusted_pk, 32)) return BVM_ERR_AUTH_FAIL;
  if (bvm_validate_program(&bundle->program) != BVM_OK) return BVM_ERR_BAD_BYTECODE;
  uint8_t digest[32]{};
  compute_bundle_digest(bundle, digest);
  if (!bvm_ct_equal(digest, bundle->digest, 32)) return BVM_ERR_TAMPERED;
  return bvm_ed25519_verify(digest, 32, trusted_pk, bundle->signature);
}

BVM_API bvm_bundle_store_t* bvm_bundle_store_create(const uint8_t trusted_pk[32]) {
  if (trusted_pk == nullptr) return nullptr;
  auto* store = new bvm_bundle_store();
  std::memcpy(store->trusted_pk, trusted_pk, 32);
  return store;
}

BVM_API void bvm_bundle_store_destroy(bvm_bundle_store_t* store) {
  delete store;
}

BVM_API int32_t bvm_bundle_hot_reload(bvm_bundle_store_t* store,
                                      const bvm_policy_bundle_t* candidate) {
  if (store == nullptr || candidate == nullptr) return BVM_ERR_INVALID_ARG;
  const int32_t vr = bvm_bundle_verify(candidate, store->trusted_pk);
  if (vr != BVM_OK) return vr;
  std::unique_lock<std::shared_mutex> lock(store->mu);
  if (store->has_policy.load(std::memory_order_relaxed) &&
      candidate->bundle_version <= store->active_version.load(std::memory_order_relaxed)) {
    return BVM_ERR_DOWNGRADE;
  }
  store->active_prog = candidate->program;
  store->active_version.store(candidate->bundle_version, std::memory_order_release);
  store->has_policy.store(true, std::memory_order_release);
  return BVM_OK;
}

BVM_API uint64_t bvm_bundle_active_version(const bvm_bundle_store_t* store) {
  if (store == nullptr) return 0;
  return store->active_version.load(std::memory_order_acquire);
}

BVM_API int32_t bvm_bundle_store_exec(const bvm_bundle_store_t* store,
                                      const bvm_request_ctx_t* ctx,
                                      uint32_t max_fuel,
                                      bvm_exec_result_t* out) {
  if (store == nullptr || ctx == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  std::shared_lock<std::shared_mutex> lock(store->mu);
  if (!store->has_policy.load(std::memory_order_acquire)) {
    out->verdict = BVM_VERDICT_DENY;
    out->fuel_used = 0;
    out->matched_rule = 0xffffffffu;
    return BVM_ERR_NOT_FOUND;
  }
  return bvm_exec(&store->active_prog, ctx, max_fuel, out);
}

}  // extern "C"
