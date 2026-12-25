#include "bvm_cache.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

void check_ca(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[cache]: %s\n", name); ++fails; }
}

}  // namespace

int run_cache_tests() {
  int fails = 0;
  const uint8_t mkey[32]{0x41, 0x42};
  uint8_t ph1[32]{0x01}, ph2[32]{0x02};
  bvm_cache_t* c = bvm_cache_create(mkey, ph1);

  // 1. Idempotency replay protection.
  const uint8_t p1[] = "{\"amount\":100}";
  const uint8_t p2[] = "{\"amount\":9999}";
  uint8_t state = 99, verdict = 99;
  check_ca(bvm_idemp_check(c, "t1", "ik-1", p1, sizeof(p1) - 1, 1000, &state, &verdict) == BVM_OK, "idemp new", fails);
  check_ca(state == BVM_IDEMP_NEW, "state new", fails);
  check_ca(bvm_idemp_commit(c, "t1", "ik-1", p1, sizeof(p1) - 1, 1000, 60, 0) == BVM_OK, "idemp commit", fails);
  check_ca(bvm_idemp_check(c, "t1", "ik-1", p1, sizeof(p1) - 1, 1010, &state, &verdict) == BVM_OK, "idemp dup", fails);
  check_ca(state == BVM_IDEMP_DUPLICATE && verdict == 0, "state dup cached verdict", fails);
  check_ca(bvm_idemp_check(c, "t1", "ik-1", p2, sizeof(p2) - 1, 1010, &state, &verdict) == BVM_ERR_REPLAY_CONFLICT,
           "mutated replay blocked", fails);
  check_ca(bvm_idemp_check(c, "t1", "ik-1", p2, sizeof(p2) - 1, 1070, &state, &verdict) == BVM_OK && state == BVM_IDEMP_NEW,
           "expired key reusable", fails);

  // 2. Tenant-isolated encrypted response cache.
  const std::string prompt = "What is our Q4 forecast?";
  const std::string resp = "CONFIDENTIAL_TENANT_A_ONLY";
  check_ca(bvm_resp_cache_put(c, "tenantA",
                              reinterpret_cast<const uint8_t*>(prompt.data()), prompt.size(),
                              reinterpret_cast<const uint8_t*>(resp.data()), resp.size(),
                              1000, 120) == BVM_OK, "cache put A", fails);
  uint8_t buf[128]{};
  size_t olen = 0;
  check_ca(bvm_resp_cache_get(c, "tenantA",
                              reinterpret_cast<const uint8_t*>(prompt.data()), prompt.size(),
                              1010, buf, sizeof(buf), &olen) == BVM_OK, "cache hit A", fails);
  check_ca(std::string(reinterpret_cast<const char*>(buf), olen) == resp, "cache exact A", fails);
  check_ca(bvm_resp_cache_get(c, "tenantB",
                              reinterpret_cast<const uint8_t*>(prompt.data()), prompt.size(),
                              1010, buf, sizeof(buf), &olen) == BVM_ERR_NOT_FOUND, "tenant B isolated", fails);

  // 3. Policy hash rotation auto-invalidates cache.
  check_ca(bvm_cache_set_policy_hash(c, ph2) == BVM_OK, "policy rotate", fails);
  check_ca(bvm_resp_cache_get(c, "tenantA",
                              reinterpret_cast<const uint8_t*>(prompt.data()), prompt.size(),
                              1010, buf, sizeof(buf), &olen) == BVM_ERR_NOT_FOUND, "policy invalidates cache", fails);

  // 4. Multi-threaded safety under TSan.
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t]() {
      const std::string tn = "mt-" + std::to_string(t);
      for (int i = 0; i < 40; ++i) {
        const std::string pr = "p-" + std::to_string(i);
        const std::string rp = "r-" + tn + "-" + std::to_string(i);
        bvm_resp_cache_put(c, tn.c_str(),
                           reinterpret_cast<const uint8_t*>(pr.data()), pr.size(),
                           reinterpret_cast<const uint8_t*>(rp.data()), rp.size(),
                           2000, 60);
        uint8_t out[64]{};
        size_t l = 0;
        bvm_resp_cache_get(c, tn.c_str(),
                           reinterpret_cast<const uint8_t*>(pr.data()), pr.size(),
                           2010, out, sizeof(out), &l);
      }
    });
  }
  for (auto& th : threads) th.join();
  check_ca(bvm_resp_cache_hits(c) > 0, "mt hits recorded", fails);

  bvm_cache_destroy(c);
  return fails;
}
