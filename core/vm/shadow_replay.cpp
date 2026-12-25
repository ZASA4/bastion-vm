#include "bvm_shadow.h"

#include <atomic>
#include <cstring>

struct bvm_shadow_engine {
  bvm_program_t enforce_prog{};
  bvm_program_t shadow_prog{};
  std::atomic<uint64_t> total{0};
  std::atomic<uint64_t> agreed{0};
  std::atomic<uint64_t> would_block{0};
  std::atomic<uint64_t> would_allow{0};
  std::atomic<uint64_t> would_approve{0};
};

extern "C" {

BVM_API bvm_shadow_engine_t* bvm_shadow_create(const bvm_program_t* enforce_prog,
                                               const bvm_program_t* shadow_prog) {
  if (enforce_prog == nullptr || shadow_prog == nullptr) return nullptr;
  if (bvm_validate_program(enforce_prog) != BVM_OK ||
      bvm_validate_program(shadow_prog) != BVM_OK) {
    return nullptr;
  }
  auto* eng = new bvm_shadow_engine();
  eng->enforce_prog = *enforce_prog;
  eng->shadow_prog = *shadow_prog;
  return eng;
}

BVM_API void bvm_shadow_destroy(bvm_shadow_engine_t* eng) {
  delete eng;
}

BVM_API int32_t bvm_shadow_eval(bvm_shadow_engine_t* eng,
                                const bvm_request_ctx_t* ctx,
                                uint32_t max_fuel,
                                bvm_shadow_eval_out_t* out) {
  if (eng == nullptr || ctx == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  bvm_exec_result_t re{}, rs{};
  const int32_t se = bvm_exec(&eng->enforce_prog, ctx, max_fuel, &re);
  if (se != BVM_OK) return se;
  const int32_t ss = bvm_exec(&eng->shadow_prog, ctx, max_fuel, &rs);
  if (ss != BVM_OK) rs.verdict = BVM_VERDICT_DENY;

  out->enforce_verdict = re.verdict;
  out->shadow_verdict = rs.verdict;
  out->enforce_fuel = re.fuel_used;
  out->shadow_fuel = rs.fuel_used;
  eng->total.fetch_add(1, std::memory_order_relaxed);
  if (re.verdict == rs.verdict) {
    out->diverged = 0;
    eng->agreed.fetch_add(1, std::memory_order_relaxed);
  } else {
    out->diverged = 1;
    if (rs.verdict == BVM_VERDICT_DENY) eng->would_block.fetch_add(1, std::memory_order_relaxed);
    else if (rs.verdict == BVM_VERDICT_ALLOW) eng->would_allow.fetch_add(1, std::memory_order_relaxed);
    else eng->would_approve.fetch_add(1, std::memory_order_relaxed);
  }
  return BVM_OK;
}

BVM_API int32_t bvm_shadow_get_stats(const bvm_shadow_engine_t* eng,
                                     bvm_shadow_stats_t* out) {
  if (eng == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  out->total_evals = eng->total.load(std::memory_order_relaxed);
  out->agreed = eng->agreed.load(std::memory_order_relaxed);
  out->would_block = eng->would_block.load(std::memory_order_relaxed);
  out->would_allow = eng->would_allow.load(std::memory_order_relaxed);
  out->would_require_approval = eng->would_approve.load(std::memory_order_relaxed);
  return BVM_OK;
}

BVM_API int32_t bvm_shadow_replay_ledger(const bvm_ledger_t* ledger,
                                         const bvm_program_t* candidate_prog,
                                         uint32_t max_fuel,
                                         bvm_shadow_stats_t* out_stats) {
  if (ledger == nullptr || candidate_prog == nullptr || out_stats == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  if (bvm_validate_program(candidate_prog) != BVM_OK) return BVM_ERR_BAD_BYTECODE;
  std::memset(out_stats, 0, sizeof(*out_stats));
  const uint64_t n = bvm_ledger_count(ledger);
  for (uint64_t i = 0; i < n; ++i) {
    bvm_ledger_entry_info_t info{};
    if (bvm_ledger_get_entry(ledger, i, &info) != BVM_OK) return BVM_ERR_INTERNAL;
    bvm_request_ctx_t ctx{info.tool, "user", "/", 0.0, 0};
    bvm_exec_result_t res{};
    const int32_t st = bvm_exec(candidate_prog, &ctx, max_fuel, &res);
    const uint8_t cand_v = (st == BVM_OK) ? res.verdict : static_cast<uint8_t>(BVM_VERDICT_DENY);
    ++out_stats->total_evals;
    if (cand_v == info.verdict) {
      ++out_stats->agreed;
    } else if (cand_v == BVM_VERDICT_DENY) {
      ++out_stats->would_block;
    } else if (cand_v == BVM_VERDICT_ALLOW) {
      ++out_stats->would_allow;
    } else {
      ++out_stats->would_require_approval;
    }
  }
  return BVM_OK;
}

}  // extern "C"
