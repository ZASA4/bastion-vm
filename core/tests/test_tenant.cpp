#include "bvm_tenant.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

void chk_tn(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[tenant]: %s\n", name); ++fails; }
}

}  // namespace

int run_tenant_tests() {
  int fails = 0;
  const uint8_t root[32]{0x10, 0x20, 0x30, 0x40};
  bvm_tenant_mgr_t* mgr = bvm_tenant_mgr_create(root);
  chk_tn(mgr != nullptr, "mgr create", fails);

  constexpr int T = 16;
  const char* dsl = "ALLOW when tool == \"chat\" and amount <= 100\n";
  for (int i = 0; i < T; ++i) {
    const std::string tid = "tenant-" + std::to_string(i);
    chk_tn(bvm_tenant_register(mgr, tid.c_str(), dsl, std::strlen(dsl), 5000.0) == BVM_OK, "register", fails);
  }
  chk_tn(bvm_tenant_active_count(mgr) == T, "16 active tenants", fails);

  // Per-tenant HKDF keys are strictly distinct
  uint8_t k0[32]{}, k1[32]{};
  bvm_tenant_derive_key(mgr, "tenant-0", k0);
  bvm_tenant_derive_key(mgr, "tenant-1", k1);
  chk_tn(std::memcmp(k0, k1, 32) != 0, "distinct per-tenant keys", fails);

  // Cache isolation: Tenant 0 puts secret, Tenant 1 cannot read it
  const uint8_t req[] = "hello";
  const uint8_t val[] = "tenant0-private-data";
  chk_tn(bvm_tenant_cache_put(mgr, "tenant-0", req, 5, val, 20, 100) == BVM_OK, "t0 cache put", fails);
  uint8_t buf[64]{}; size_t blen = 0;
  chk_tn(bvm_tenant_cache_get(mgr, "tenant-0", req, 5, 101, buf, sizeof(buf), &blen) == BVM_OK && blen == 20,
         "t0 cache hit", fails);
  chk_tn(bvm_tenant_cache_get(mgr, "tenant-1", req, 5, 101, buf, sizeof(buf), &blen) == BVM_ERR_NOT_FOUND,
         "t1 cache isolated", fails);

  // Quarantine Tenant 0 -> Tenant 0 denied, Tenants 1..15 unaffected under 16 threads
  chk_tn(bvm_tenant_quarantine(mgr, "tenant-0", 1) == BVM_OK, "quarantine t0", fails);
  std::atomic<int> tfails{0};
  std::vector<std::thread> ths;
  for (int i = 0; i < T; ++i) {
    ths.emplace_back([mgr, i, &tfails]() {
      const std::string tid = "tenant-" + std::to_string(i);
      bvm_request_ctx_t ctx{"chat", "agent", "/", 10.0, 0};
      for (int k = 0; k < 50; ++k) {
        bvm_exec_result_t res{};
        const int32_t rc = bvm_tenant_eval(mgr, tid.c_str(), &ctx, &res);
        if (i == 0) {
          if (rc != BVM_ERR_REVOKED || res.verdict != BVM_VERDICT_DENY) tfails.fetch_add(1);
        } else {
          if (rc != BVM_OK || res.verdict != BVM_VERDICT_ALLOW) tfails.fetch_add(1);
        }
      }
    });
  }
  for (auto& t : ths) t.join();
  chk_tn(tfails.load() == 0, "16-thread isolation & zero collateral impact", fails);
  bvm_tenant_mgr_destroy(mgr);
  return fails;
}
