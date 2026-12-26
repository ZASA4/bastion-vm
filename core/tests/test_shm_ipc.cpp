#include "bvm_shm_ipc.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

namespace {

void chk_sh(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[shm_ipc]: %s\n", name); ++fails; }
}

}  // namespace

int run_shm_ipc_tests() {
  int fails = 0;
  bvm_shm_ring_t* r = bvm_shm_ring_create(1024);
  chk_sh(r != nullptr, "ring create", fails);

  // Backpressure test: fill ring to 1024, verify next push returns BVM_ERR_QUEUE_FULL
  bvm_shm_envelope_t env{};
  env.len = 16;
  for (size_t i = 0; i < 1024; ++i) {
    env.seq = i;
    chk_sh(bvm_shm_ring_push(r, &env) == BVM_OK, "fill push", fails);
  }
  chk_sh(bvm_shm_ring_push(r, &env) == BVM_ERR_QUEUE_FULL, "backpressure full", fails);
  chk_sh(bvm_shm_ring_size(r) == 1024u, "size 1024", fails);
  for (size_t i = 0; i < 1024; ++i) {
    bvm_shm_envelope_t out{};
    chk_sh(bvm_shm_ring_pop(r, &out) == BVM_OK && out.seq == i, "drain seq", fails);
  }
  chk_sh(bvm_shm_ring_pop(r, &env) == BVM_ERR_NOT_FOUND, "empty pop", fails);

  // 100,000 message producer/consumer stress test with CRC32 & monotonic sequence
  constexpr uint64_t kTotal = 100000u;
  std::atomic<int> bad{0};
  const auto t0 = std::chrono::steady_clock::now();
  std::thread prod([&]() {
    for (uint64_t i = 0; i < kTotal; ++i) {
      bvm_shm_envelope_t e{};
      e.seq = i; e.kind = static_cast<uint16_t>(i & 3u); e.len = 24;
      std::memcpy(e.payload, &i, 8);
      std::memset(e.payload + 8, static_cast<int>(i & 0xffu), 16);
      e.crc32 = bvm_shm_crc32(e.payload, e.len);
      while (bvm_shm_ring_push(r, &e) == BVM_ERR_QUEUE_FULL) {
        std::this_thread::yield();
      }
    }
  });
  std::thread cons([&]() {
    uint64_t expect = 0;
    while (expect < kTotal) {
      bvm_shm_envelope_t e{};
      if (bvm_shm_ring_pop(r, &e) == BVM_OK) {
        if (e.seq != expect || e.len != 24 || bvm_shm_crc32(e.payload, e.len) != e.crc32) {
          bad.fetch_add(1);
        }
        ++expect;
      } else {
        std::this_thread::yield();
      }
    }
  });
  prod.join();
  cons.join();
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now() - t0).count();
  chk_sh(bad.load() == 0, "100k zero corruption", fails);
  chk_sh(bvm_shm_ring_size(r) == 0u, "ring drained", fails);
  chk_sh(ns >= 0, "latency measured", fails);
  bvm_shm_ring_destroy(r);
  return fails;
}
