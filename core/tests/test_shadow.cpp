#include "bvm_shadow.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {

void check_sh(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[shadow]: %s\n", name); ++fails; }
}

}  // namespace

int run_shadow_tests() {
  int fails = 0;
  const char* enforce_dsl =
    "ALLOW when tool == \"read\"\n"
    "ALLOW when tool == \"write\"\n";
  const char* stricter_dsl =
    "ALLOW when tool == \"read\"\n"
    "DENY when tool == \"write\"\n";
  bvm_program_t pe{}, ps{};
  check_sh(bvm_compile(enforce_dsl, std::strlen(enforce_dsl), &pe) == BVM_OK, "compile enforce", fails);
  check_sh(bvm_compile(stricter_dsl, std::strlen(stricter_dsl), &ps) == BVM_OK, "compile shadow", fails);

  bvm_shadow_engine_t* sh = bvm_shadow_create(&pe, &ps);
  check_sh(sh != nullptr, "shadow create ok", fails);
  bvm_shadow_eval_out_t eo{};
  bvm_request_ctx_t cr{"read", "user", "/", 0.0, 0};
  bvm_request_ctx_t cw{"write", "user", "/", 0.0, 0};
  check_sh(bvm_shadow_eval(sh, &cr, 128, &eo) == BVM_OK &&
           eo.enforce_verdict == BVM_VERDICT_ALLOW && eo.diverged == 0,
           "shadow read agrees", fails);
  check_sh(bvm_shadow_eval(sh, &cw, 128, &eo) == BVM_OK &&
           eo.enforce_verdict == BVM_VERDICT_ALLOW &&
           eo.shadow_verdict == BVM_VERDICT_DENY && eo.diverged == 1,
           "shadow write diverges without affecting enforce", fails);
  bvm_shadow_stats_t st{};
  bvm_shadow_get_stats(sh, &st);
  check_sh(st.total_evals == 2 && st.agreed == 1 && st.would_block == 1,
           "shadow stats exact", fails);
  bvm_shadow_destroy(sh);

  // Replay 500 historical ledger events against stricter candidate policy
  uint8_t seed[32]{}, pk[32]{}, sk[64]{};
  seed[0] = 0x55;
  bvm_ed25519_keypair(seed, pk, sk);
  bvm_ledger_t* ledger = bvm_ledger_create(sk);
  for (uint64_t i = 0; i < 500; ++i) {
    const char* tool = (i % 5 == 0) ? "write" : "read";  // 100 writes, 400 reads
    bvm_ledger_append(ledger, 1700000000 + i, BVM_VERDICT_ALLOW, "acme", tool, nullptr, 0, nullptr);
  }
  bvm_shadow_stats_t rep{};
  check_sh(bvm_shadow_replay_ledger(ledger, &ps, 128, &rep) == BVM_OK, "replay ledger ok", fails);
  check_sh(rep.total_evals == 500 && rep.agreed == 400 && rep.would_block == 100,
           "replay exact divergence (400 agree, 100 would_block)", fails);
  bvm_ledger_destroy(ledger);
  return fails;
}
