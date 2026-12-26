#include "bvm_enclave_mem.h"
#include "bvm_crypto.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

namespace {

void chk_em(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[enclave_mem]: %s\n", name); ++fails; }
}

}  // namespace

int run_enclave_mem_tests() {
  int fails = 0;
  bvm_enclave_buf_t eb{};
  chk_em(bvm_enclave_alloc(64, &eb) == BVM_OK, "alloc 64", fails);
  chk_em(eb.ptr != nullptr && eb.mapping != nullptr && eb.map_len >= 12288u, "guard pages sized", fails);
  chk_em(bvm_enclave_verify(&eb) == BVM_OK, "canary intact", fails);

  uint8_t* p = static_cast<uint8_t*>(eb.ptr);
  for (size_t i = 0; i < 64; ++i) p[i] = static_cast<uint8_t>(0xA0u + i);
  chk_em(bvm_enclave_verify(&eb) == BVM_OK, "canary after write", fails);

  // Corrupt trailing canary -> verify detects tampering
  uint8_t saved = p[64];
  p[64] ^= 0x01u;
  chk_em(bvm_enclave_verify(&eb) == BVM_ERR_TAMPERED, "canary tamper detected", fails);
  p[64] = saved;
  chk_em(bvm_enclave_verify(&eb) == BVM_OK, "canary restored", fails);

  bvm_enclave_free(&eb);
  chk_em(eb.ptr == nullptr && eb.mapping == nullptr && eb.len == 0, "zeroized handle", fails);

  // Multi-threaded enclave alloc/verify/free stress
  std::atomic<int> tfails{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([t, &tfails]() {
      for (int i = 0; i < 32; ++i) {
        bvm_enclave_buf_t b{};
        const size_t sz = static_cast<size_t>(32 + ((t * 17 + i * 13) % 256));
        if (bvm_enclave_alloc(sz, &b) != BVM_OK) { tfails.fetch_add(1); continue; }
        std::memset(b.ptr, static_cast<int>(t + i), sz);
        if (bvm_enclave_verify(&b) != BVM_OK) tfails.fetch_add(1);
        bvm_enclave_free(&b);
      }
    });
  }
  for (auto& th : threads) th.join();
  chk_em(tfails.load() == 0, "mt enclave stress", fails);
  return fails;
}
