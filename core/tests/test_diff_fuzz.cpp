#include "tests/test_fuzz_helpers.hpp"
#include "tests/test_fuzz_part2.hpp"
#include "tests/test_fuzz_part3.hpp"

#include <cstdio>

int run_diff_fuzz_tests() {
  bvm_fuzz::Rng rng;
  int passed = 0;
  int fails = 0;
  fails += bvm_fuzz::fuzz_crypto_8000(rng, passed);
  fails += bvm_fuzz::fuzz_vm_bundle_prover_8000(rng, passed);
  fails += bvm_fuzz::fuzz_ifc_inj_canary_anomaly_10000(rng, passed);
  fails += bvm_fuzz::fuzz_caps_quorum_7000(rng, passed);
  fails += bvm_fuzz::fuzz_pii_vault_6000(rng, passed);
  fails += bvm_fuzz::fuzz_tx_sandbox_2000(rng, passed);
  fails += bvm_fuzz::fuzz_ledger_shadow_budget_license_9000(rng, passed);
  // Phase 2 expansion (+100,000 cases -> 150,000 total)
  fails += bvm_fuzz::fuzz_crypto_phase2_17000(rng, passed);
  fails += bvm_fuzz::fuzz_vm_hierarchy_temporal_17000(rng, passed);
  fails += bvm_fuzz::fuzz_ifc_inj_12000(rng, passed);
  fails += bvm_fuzz::fuzz_schema_ssrf_20000(rng, passed);
  fails += bvm_fuzz::fuzz_simd_stream_12000(rng, passed);
  fails += bvm_fuzz::fuzz_cache_idemp_13000(rng, passed);
  fails += bvm_fuzz::fuzz_wire_siem_wal_9000(rng, passed);
  if (passed != 150000 || fails != 0) {
    std::fprintf(stderr, "FAIL[diff_fuzz]: passed=%d/150000 fails=%d\n", passed, fails);
    return fails > 0 ? fails : 1;
  }
  return 0;
}
