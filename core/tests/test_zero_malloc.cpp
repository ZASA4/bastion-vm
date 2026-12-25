#include "bvm_arena.h"
#include "bvm_hierarchy.h"
#include "bvm_ssrf.h"
#include "bvm_temporal.h"
#include "bvm_vm.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>

static std::atomic<bool> g_track_allocs{false};
static std::atomic<uint64_t> g_heap_allocs{0};

void* operator new(std::size_t sz) {
  if (g_track_allocs.load(std::memory_order_relaxed)) {
    g_heap_allocs.fetch_add(1, std::memory_order_relaxed);
  }
  void* p = std::malloc(sz == 0 ? 1 : sz);
  if (!p) throw std::bad_alloc();
  return p;
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

int main() {
  const char* dsl =
    "DENY when tool == \"shell\" and taint_level <= 3\n"
    "ALLOW when tool == \"read\" and path_under \"/workspace\" and amount <= 100\n";
  bvm_program_t prog{};
  if (bvm_compile(dsl, std::strlen(dsl), &prog) != BVM_OK) return 1;

  bvm_hierarchy_t hier;
  bvm_hierarchy_init(&hier);
  bvm_hierarchy_set_tier(&hier, BVM_POLICY_TIER_ORG_ROOT, &prog);
  bvm_hierarchy_set_tier(&hier, BVM_POLICY_TIER_DEPT, &prog);
  bvm_hierarchy_set_tier(&hier, BVM_POLICY_TIER_AGENT, &prog);

  bvm_temporal_engine_t temp;
  bvm_temporal_init(&temp);
  bvm_temporal_add_require_between(&temp, "fin_transfer", "quorum_approved", "web_fetch", 5000);

  bvm_ssrf_policy_t ssrf;
  bvm_ssrf_policy_init(&ssrf, 1);

  alignas(16) uint8_t backing[4096]{};
  bvm_arena_t arena{};
  bvm_arena_init(&arena, backing, sizeof(backing));
  bvm_request_ctx_t ctx{"read", "dev", "/workspace/main.cpp", 10.0, 1};
  const char* safe_url = "https://api.openai.com/v1/chat/completions";
  const size_t safe_len = std::strlen(safe_url);

  // Warmup once, then prove 0 heap allocations across 10,000 full Phase 2 hot-path evals.
  bvm_hierarchy_result_t hres{};
  uint32_t vio = 0;
  bvm_hierarchy_eval(&hier, &ctx, 256, &hres);
  bvm_temporal_step(&temp, "read", 1, &vio);
  bvm_ssrf_check(&ssrf, safe_url, safe_len);

  g_heap_allocs.store(0, std::memory_order_relaxed);
  g_track_allocs.store(true, std::memory_order_relaxed);
  for (int i = 0; i < 10000; ++i) {
    bvm_arena_reset(&arena);
    void* slot = bvm_arena_alloc(&arena, sizeof(bvm_hierarchy_result_t), 16);
    if (slot == nullptr) return 2;
    auto* out = static_cast<bvm_hierarchy_result_t*>(slot);
    if (bvm_hierarchy_eval(&hier, &ctx, 256, out) != BVM_OK ||
        out->effective_verdict != BVM_VERDICT_ALLOW) return 3;
    if (bvm_temporal_step(&temp, "read", static_cast<uint64_t>(i + 2), &vio) != BVM_OK) return 4;
    if (bvm_ssrf_check(&ssrf, safe_url, safe_len) != BVM_OK) return 5;
  }
  g_track_allocs.store(false, std::memory_order_relaxed);

  const uint64_t allocs = g_heap_allocs.load(std::memory_order_relaxed);
  if (allocs != 0) {
    std::fprintf(stderr, "FAIL: hot_eval_heap_allocs=%llu (expected 0)\n",
                 static_cast<unsigned long long>(allocs));
    return 1;
  }
  std::printf("test_zero_malloc PASS (hot_eval_heap_allocs=0, iters=10000)\n");
  return 0;
}
