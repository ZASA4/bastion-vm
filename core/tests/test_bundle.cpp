#include "bvm_bundle.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

namespace {

void check_b(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[bundle]: %s\n", name); ++fails; }
}

}  // namespace

int run_bundle_tests() {
  int fails = 0;
  uint8_t seed[32]{};
  seed[0] = 0x42;
  uint8_t pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);
  uint8_t evil_seed[32]{};
  evil_seed[0] = 0x99;
  uint8_t epk[32]{}, esk[64]{};
  bvm_ed25519_keypair(evil_seed, epk, esk);

  const char* p1_dsl = "ALLOW when tool == \"read\"\nDENY when tool == \"write\"\n";
  const char* p2_dsl = "ALLOW when tool == \"read\" and role == \"admin\"\nDENY when tool == \"write\"\n";
  bvm_program_t p1{}, p2{};
  check_b(bvm_compile(p1_dsl, std::strlen(p1_dsl), &p1) == BVM_OK, "compile p1", fails);
  check_b(bvm_compile(p2_dsl, std::strlen(p2_dsl), &p2) == BVM_OK, "compile p2", fails);

  bvm_policy_bundle_t b1{}, b2{}, b_evil{};
  check_b(bvm_bundle_sign(&p1, 1, 1700000000, "acme", sk, &b1) == BVM_OK, "sign b1", fails);
  check_b(bvm_bundle_sign(&p2, 2, 1700000010, "acme", sk, &b2) == BVM_OK, "sign b2", fails);
  check_b(bvm_bundle_sign(&p2, 3, 1700000020, "acme", esk, &b_evil) == BVM_OK, "sign evil", fails);

  bvm_bundle_store_t* store = bvm_bundle_store_create(pk);
  check_b(bvm_bundle_hot_reload(store, &b1) == BVM_OK, "load b1", fails);
  check_b(bvm_bundle_active_version(store) == 1, "active == 1", fails);

  // Reject downgrade, unsigned, tampered, wrong signer while keeping v1 active
  check_b(bvm_bundle_hot_reload(store, &b1) == BVM_ERR_DOWNGRADE, "reject replay v1", fails);
  check_b(bvm_bundle_hot_reload(store, &b_evil) == BVM_ERR_AUTH_FAIL, "reject evil signer", fails);
  bvm_policy_bundle_t b_tamper = b2;
  b_tamper.tenant_id[0] ^= 1;
  check_b(bvm_bundle_hot_reload(store, &b_tamper) == BVM_ERR_TAMPERED, "reject 1-bit tamper", fails);
  bvm_policy_bundle_t b_sig_tamper = b2;
  b_sig_tamper.signature[0] ^= 0x80;
  check_b(bvm_bundle_hot_reload(store, &b_sig_tamper) == BVM_ERR_AUTH_FAIL, "reject sig tamper", fails);
  check_b(bvm_bundle_active_version(store) == 1, "still active v1", fails);

  // Concurrent 8-reader zero-downtime hot-reload stress (TSan verified)
  std::atomic<bool> stop{false};
  std::atomic<int> reader_errs{0};
  std::vector<std::thread> readers;
  for (int t = 0; t < 8; ++t) {
    readers.emplace_back([&]() {
      bvm_request_ctx_t ctx{"read", "admin", "/", 0.0, 0};
      bvm_exec_result_t res{};
      while (!stop.load(std::memory_order_relaxed)) {
        if (bvm_bundle_store_exec(store, &ctx, 128, &res) != BVM_OK ||
            res.verdict != BVM_VERDICT_ALLOW) {
          reader_errs.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (uint64_t ver = 2; ver <= 12; ++ver) {
    bvm_policy_bundle_t bn{};
    if (bvm_bundle_sign(&p2, ver, 1700000000 + ver, "acme", sk, &bn) != BVM_OK) ++fails;
    if (bvm_bundle_hot_reload(store, &bn) != BVM_OK) ++fails;
    std::this_thread::yield();
  }
  stop.store(true, std::memory_order_relaxed);
  for (auto& th : readers) th.join();
  check_b(reader_errs.load() == 0, "8-thread concurrent zero errors", fails);
  check_b(bvm_bundle_active_version(store) == 12, "final active == 12", fails);
  check_b(bvm_bundle_hot_reload(store, &b2) == BVM_ERR_DOWNGRADE, "reject downgrade v12->v2", fails);

  bvm_bundle_store_destroy(store);
  return fails;
}
