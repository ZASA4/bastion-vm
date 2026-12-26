#include "bvm_tenant.h"
#include "bvm_cache.h"
#include "bvm_crypto.h"
#include "bvm_enclave_mem.h"
#include "bvm_jit.h"
#include "bvm_kms.h"

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>

struct TenantSlot {
  mutable std::mutex mu;
  std::string id;
  bvm_enclave_buf_t key_eb{};
  bvm_jit_prog_t* jit = nullptr;
  bvm_cache_t* cache = nullptr;
  double budget_limit = 0.0;
  double spent = 0.0;
  std::atomic<bool> quarantined{false};
  ~TenantSlot() {
    if (jit) bvm_jit_free(jit);
    if (cache) bvm_cache_destroy(cache);
    bvm_enclave_free(&key_eb);
  }
};

struct bvm_tenant_mgr {
  mutable std::mutex mu;
  bvm_enclave_buf_t root_eb{};
  std::unordered_map<std::string, TenantSlot*> slots;
  ~bvm_tenant_mgr() {
    for (auto& kv : slots) delete kv.second;
    bvm_enclave_free(&root_eb);
  }
};

namespace {

TenantSlot* find_slot(const bvm_tenant_mgr_t* mgr, const char* tenant_id) {
  if (!mgr || !tenant_id || tenant_id[0] == '\0') return nullptr;
  std::lock_guard<std::mutex> lk(mgr->mu);
  auto it = mgr->slots.find(tenant_id);
  return it == mgr->slots.end() ? nullptr : it->second;
}

}  // namespace

extern "C" {

BVM_API bvm_tenant_mgr_t* bvm_tenant_mgr_create(const uint8_t master_root[32]) {
  if (!master_root) return nullptr;
  auto* m = new bvm_tenant_mgr();
  if (bvm_enclave_alloc(32, &m->root_eb) != BVM_OK) { delete m; return nullptr; }
  std::memcpy(m->root_eb.ptr, master_root, 32);
  return m;
}

BVM_API void bvm_tenant_mgr_destroy(bvm_tenant_mgr_t* mgr) { delete mgr; }

BVM_API int32_t bvm_tenant_register(bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                    const char* policy_dsl, size_t dsl_len,
                                    double budget_limit) {
  if (!mgr || !tenant_id || tenant_id[0] == '\0' || !policy_dsl || dsl_len == 0) return BVM_ERR_INVALID_ARG;
  bvm_program_t prog{};
  const int32_t cr = bvm_compile(policy_dsl, dsl_len, &prog);
  if (cr != BVM_OK) return cr;

  std::lock_guard<std::mutex> lk(mgr->mu);
  if (mgr->slots.count(tenant_id) == 0 && mgr->slots.size() >= BVM_MAX_TENANTS) return BVM_ERR_BUDGET_EXCEEDED;
  auto* slot = new TenantSlot();
  slot->id = tenant_id;
  slot->budget_limit = budget_limit;
  if (bvm_enclave_alloc(32, &slot->key_eb) != BVM_OK) { delete slot; return BVM_ERR_INTERNAL; }
  uint8_t prk[32]{};
  bvm_hkdf_extract(nullptr, 0, static_cast<const uint8_t*>(mgr->root_eb.ptr), 32, prk);
  const std::string info = std::string("bvm-tenant-v1:") + tenant_id;
  bvm_hkdf_expand(prk, reinterpret_cast<const uint8_t*>(info.data()), info.size(),
                  static_cast<uint8_t*>(slot->key_eb.ptr), 32);
  bvm_secure_zero(prk, 32);

  if (bvm_jit_compile(&prog, &slot->jit) != BVM_OK) { delete slot; return BVM_ERR_BAD_BYTECODE; }
  uint8_t ph[32]{};
  bvm_sha256(reinterpret_cast<const uint8_t*>(policy_dsl), dsl_len, ph);
  slot->cache = bvm_cache_create(static_cast<const uint8_t*>(slot->key_eb.ptr), ph);

  auto it = mgr->slots.find(tenant_id);
  if (it != mgr->slots.end()) { delete it->second; it->second = slot; }
  else mgr->slots.emplace(tenant_id, slot);
  return BVM_OK;
}

BVM_API int32_t bvm_tenant_quarantine(bvm_tenant_mgr_t* mgr, const char* tenant_id, int quarantined) {
  TenantSlot* s = find_slot(mgr, tenant_id);
  if (!s) return BVM_ERR_NOT_FOUND;
  s->quarantined.store(quarantined != 0, std::memory_order_release);
  return BVM_OK;
}

BVM_API int32_t bvm_tenant_eval(bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                const bvm_request_ctx_t* ctx, bvm_exec_result_t* out_res) {
  if (!ctx || !out_res) return BVM_ERR_INVALID_ARG;
  TenantSlot* s = find_slot(mgr, tenant_id);
  if (!s) return BVM_ERR_NOT_FOUND;
  if (s->quarantined.load(std::memory_order_acquire)) {
    out_res->verdict = BVM_VERDICT_DENY;
    out_res->fuel_used = 0;
    out_res->matched_rule = 0xffffffffu;
    return BVM_ERR_REVOKED;
  }
  std::lock_guard<std::mutex> lk(s->mu);
  if (s->budget_limit > 0.0 && ctx->amount > 0.0 && s->spent + ctx->amount > s->budget_limit) {
    out_res->verdict = BVM_VERDICT_DENY;
    return BVM_ERR_BUDGET_EXCEEDED;
  }
  const int32_t rc = bvm_jit_exec(s->jit, ctx, BVM_DEFAULT_FUEL, out_res);
  if (rc == BVM_OK && out_res->verdict == BVM_VERDICT_ALLOW && ctx->amount > 0.0) {
    s->spent += ctx->amount;
  }
  return rc;
}

BVM_API int32_t bvm_tenant_derive_key(const bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                      uint8_t out_key[32]) {
  if (!out_key) return BVM_ERR_INVALID_ARG;
  TenantSlot* s = find_slot(mgr, tenant_id);
  if (!s) return BVM_ERR_NOT_FOUND;
  std::lock_guard<std::mutex> lk(s->mu);
  std::memcpy(out_key, s->key_eb.ptr, 32);
  return BVM_OK;
}

BVM_API int32_t bvm_tenant_cache_put(bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                     const uint8_t* req, size_t req_len,
                                     const uint8_t* resp, size_t resp_len, uint64_t now_s) {
  TenantSlot* s = find_slot(mgr, tenant_id);
  if (!s) return BVM_ERR_NOT_FOUND;
  std::lock_guard<std::mutex> lk(s->mu);
  return bvm_resp_cache_put(s->cache, tenant_id, req, req_len, resp, resp_len, now_s, 60);
}

BVM_API int32_t bvm_tenant_cache_get(bvm_tenant_mgr_t* mgr, const char* tenant_id,
                                     const uint8_t* req, size_t req_len, uint64_t now_s,
                                     uint8_t* out, size_t out_cap, size_t* out_len) {
  TenantSlot* s = find_slot(mgr, tenant_id);
  if (!s) return BVM_ERR_NOT_FOUND;
  std::lock_guard<std::mutex> lk(s->mu);
  return bvm_resp_cache_get(s->cache, tenant_id, req, req_len, now_s, out, out_cap, out_len);
}

BVM_API uint32_t bvm_tenant_active_count(const bvm_tenant_mgr_t* mgr) {
  if (!mgr) return 0u;
  std::lock_guard<std::mutex> lk(mgr->mu);
  return static_cast<uint32_t>(mgr->slots.size());
}

}  // extern "C"
