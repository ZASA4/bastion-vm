#include "bastion_vm.h"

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
  bvm_jit_prog_t* jit = nullptr;
  if (bvm_jit_compile(&prog, &jit) != BVM_OK) return 1;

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

  uint8_t key[32]{0x42};
  bvm_ifc_engine_t* ifc = bvm_ifc_create(nullptr);
  bvm_ifc_label_node(ifc, 1, BVM_CONF_PUBLIC, "prompt");
  bvm_canary_engine_t* canary = bvm_canary_create(key, "zm-canary");
  bvm_budget_engine_t* budget = bvm_budget_create();
  bvm_budget_policy_t bpol{10000000.0, 100000000u, 1000u, 60u};
  bvm_budget_configure_tenant(budget, "t1", &bpol);
  bvm_anomaly_guard_t* ag = bvm_anomaly_create(0.1, 4.0, 10);

  bvm_decimal_t d_a{}, d_b{}, d_sum{};
  bvm_dec_parse("0.1", 3, &d_a);
  bvm_dec_parse("0.2", 3, &d_b);

  alignas(16) uint8_t backing[4096]{};
  bvm_arena_t arena{};
  bvm_arena_init(&arena, backing, sizeof(backing));
  bvm_request_ctx_t ctx{"read", "dev", "/workspace/main.cpp", 10.0, 1};
  const char* safe_url = "https://api.openai.com/v1/chat/completions";
  const size_t safe_len = std::strlen(safe_url);
  const char* safe_prompt = "Summarize today's team standup notes concisely.";
  const size_t prompt_len = std::strlen(safe_prompt);

  bvm_hierarchy_result_t hres{};
  bvm_exec_result_t jres{};
  bvm_dlp_result_t dlp{};
  bvm_anomaly_result_t ares{};
  uint32_t vio = 0;

  // Warmup once, then prove 0 heap allocations across 100,000 full hot-path evals.
  bvm_jit_exec(jit, &ctx, 256, &jres);
  bvm_dec_add(&d_a, &d_b, &d_sum);
  bvm_hierarchy_eval(&hier, &ctx, 256, &hres);
  bvm_temporal_step(&temp, "read", 1, &vio);
  bvm_ssrf_check(&ssrf, safe_url, safe_len);
  bvm_dlp_classify(safe_prompt, prompt_len, 4.5, &dlp);
  bvm_ifc_check_sink(ifc, 1, BVM_SINK_HTTP_OUT, BVM_CONF_PUBLIC, 0);
  bvm_canary_scan_outbound(canary, safe_prompt, prompt_len);
  bvm_budget_check_and_charge(budget, "t1", 1000u, 1u, 0.001, nullptr);
  bvm_anomaly_observe(ag, "t1", BVM_METRIC_TOKEN_BURN, 10.0, &ares);

  constexpr int kIters = 100000;
  g_heap_allocs.store(0, std::memory_order_relaxed);
  g_track_allocs.store(true, std::memory_order_relaxed);
  for (int i = 0; i < kIters; ++i) {
    bvm_arena_reset(&arena);
    void* slot = bvm_arena_alloc(&arena, sizeof(bvm_hierarchy_result_t), 16);
    if (slot == nullptr) return 2;
    auto* out = static_cast<bvm_hierarchy_result_t*>(slot);
    if (bvm_jit_exec(jit, &ctx, 256, &jres) != BVM_OK || jres.verdict != BVM_VERDICT_ALLOW) return 10;
    if (bvm_dec_add(&d_a, &d_b, &d_sum) != BVM_OK) return 11;
    if (bvm_hierarchy_eval(&hier, &ctx, 256, out) != BVM_OK ||
        out->effective_verdict != BVM_VERDICT_ALLOW) return 3;
    if (bvm_temporal_step(&temp, "read", static_cast<uint64_t>(i + 2), &vio) != BVM_OK) return 4;
    if (bvm_ssrf_check(&ssrf, safe_url, safe_len) != BVM_OK) return 5;
    if (bvm_dlp_classify(safe_prompt, prompt_len, 4.5, &dlp) != BVM_OK || dlp.blocked) return 6;
    if (bvm_ifc_check_sink(ifc, 1, BVM_SINK_HTTP_OUT, BVM_CONF_PUBLIC, 0) != BVM_OK) return 7;
    if (bvm_canary_scan_outbound(canary, safe_prompt, prompt_len) != BVM_OK) return 8;
    if (bvm_budget_check_and_charge(budget, "t1", static_cast<uint64_t>(1001 + i), 1u, 0.001, nullptr) != BVM_OK) return 9;
    bvm_anomaly_observe(ag, "t1", BVM_METRIC_TOKEN_BURN, 10.0, &ares);
  }
  g_track_allocs.store(false, std::memory_order_relaxed);

  const uint64_t allocs = g_heap_allocs.load(std::memory_order_relaxed);
  bvm_anomaly_destroy(ag);
  bvm_budget_destroy(budget);
  bvm_canary_destroy(canary);
  bvm_ifc_destroy(ifc);
  bvm_jit_free(jit);

  if (allocs != 0) {
    std::fprintf(stderr, "FAIL: hot_eval_heap_allocs=%llu (expected 0)\n",
                 static_cast<unsigned long long>(allocs));
    return 1;
  }
  std::printf("test_zero_malloc PASS (hot_eval_heap_allocs=0, iters=%d)\n", kIters);
  return 0;
}
