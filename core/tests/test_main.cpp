#include "bvm_abi.h"

#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <string>

static int g_failures = 0;

static void check(bool cond, const char* name) {
  if (!cond) {
    std::fprintf(stderr, "FAIL: %s\n", name);
    ++g_failures;
  }
}

static int run_core_abi() {
  const int before = g_failures;
  check(std::strcmp(bvm_version(), "1.0.0") == 0, "bvm_version == 1.0.0");
  check(bvm_abi_version() == 1u, "bvm_abi_version == 1");
  const uint32_t caps = bvm_platform_caps();
  check((caps & BVM_CAP_PTHREAD) != 0u, "cap pthread");
  check((caps & BVM_CAP_POSIX_SETRLIMIT) != 0u, "cap setrlimit");
  check(std::strcmp(bvm_status_str(BVM_OK), "OK") == 0, "status OK");
  check(std::strcmp(bvm_status_str(BVM_ERR_FUEL_EXHAUSTED), "FUEL_EXHAUSTED") == 0,
        "status FUEL_EXHAUSTED");
  check(std::strcmp(bvm_status_str(999), "UNKNOWN") == 0, "status UNKNOWN");
  return g_failures - before;
}

int run_crypto_tests();
int run_frost_tests();
int run_aes_gcm_tests();
int run_pqc_tests();
int run_mldsa_tests();
int run_zk_proof_tests();
int run_tunnel_tests();
int run_tls13_tests();
int run_x509_tests();
int run_post_tests();
int run_cluster_tests();
int run_raft_tests();
int run_dst_chaos_tests();
int run_shm_ipc_tests();
int run_rollout_tests();
int run_smt_prover_tests();
int run_packs_tests();
int run_vm_tests();
int run_jit_vm_tests();
int run_static_verify_tests();
int run_bundle_tests();
int run_prover_tests();
int run_ifc_tests();
int run_auth_tests();
int run_injection_tests();
int run_multimodal_tests();
int run_model_guard_tests();
int run_ast_guard_tests();
int run_i18n_deep_tests();
int run_mcp_pin_tests();
int run_phase4_integration_tests();
int run_caps_tests();
int run_quorum_tests();
int run_vault_tests();
int run_stream_vault_tests();
int run_kms_tests();
int run_hsm_tests();
int run_enclave_mem_tests();
int run_wal_tests();
int run_temporal_tests();
int run_hierarchy_tests();
int run_schema_tests();
int run_ssrf_tests();
int run_sandbox_kernel_tests();
int run_wire_tests();
int run_ws_h2_tests();
int run_grpc_tests();
int run_cache_tests();
int run_net_proxy_tests();
int run_proxy_load_tests();
int run_sse_keepalive_tests();
int run_proxy_apex_tests();
int run_proxy_gold_tests();
int run_dlp_tests();
int run_siem_tests();
int run_forensics_tests();
int run_tenant_tests();
int run_hitl_tests();
int run_metering_tests();
int run_phase5_integration_tests();
int run_cpp_sdk_tests();
int run_auditor_tests();
int run_canary_tests();
int run_tx_tests();
int run_ledger_tests();
int run_budget_tests();
int run_anomaly_tests();
int run_shadow_tests();
int run_license_tests();
int run_diff_fuzz_tests();
int run_evo_fuzz_tests();
int run_soak_tests();

struct SuiteEntry {
  const char* name;
  int (*fn)();
};

static const SuiteEntry kSuites[] = {
  {"core", run_core_abi},
  {"crypto", run_crypto_tests},
  {"frost", run_frost_tests},
  {"aes_gcm", run_aes_gcm_tests},
  {"pqc", run_pqc_tests},
  {"mldsa", run_mldsa_tests},
  {"zk", run_zk_proof_tests},
  {"tunnel", run_tunnel_tests},
  {"tls13", run_tls13_tests},
  {"x509", run_x509_tests},
  {"post", run_post_tests},
  {"cluster", run_cluster_tests},
  {"raft", run_raft_tests},
  {"dst", run_dst_chaos_tests},
  {"shm_ipc", run_shm_ipc_tests},
  {"rollout", run_rollout_tests},
  {"smt", run_smt_prover_tests},
  {"packs", run_packs_tests},
  {"vm", run_vm_tests},
  {"jit_vm", run_jit_vm_tests},
  {"static_verify", run_static_verify_tests},
  {"bundle", run_bundle_tests},
  {"prover", run_prover_tests},
  {"ifc", run_ifc_tests},
  {"auth", run_auth_tests},
  {"injection", run_injection_tests},
  {"multimodal", run_multimodal_tests},
  {"model_guard", run_model_guard_tests},
  {"ast_guard", run_ast_guard_tests},
  {"i18n_deep", run_i18n_deep_tests},
  {"mcp_pin", run_mcp_pin_tests},
  {"phase4", run_phase4_integration_tests},
  {"caps", run_caps_tests},
  {"quorum", run_quorum_tests},
  {"vault", run_vault_tests},
  {"stream_vault", run_stream_vault_tests},
  {"kms", run_kms_tests},
  {"hsm", run_hsm_tests},
  {"enclave_mem", run_enclave_mem_tests},
  {"wal", run_wal_tests},
  {"temporal", run_temporal_tests},
  {"hierarchy", run_hierarchy_tests},
  {"schema", run_schema_tests},
  {"ssrf", run_ssrf_tests},
  {"sandbox_kernel", run_sandbox_kernel_tests},
  {"wire", run_wire_tests},
  {"ws_h2", run_ws_h2_tests},
  {"grpc", run_grpc_tests},
  {"cache", run_cache_tests},
  {"net_proxy", run_net_proxy_tests},
  {"proxy_load", run_proxy_load_tests},
  {"sse_ka", run_sse_keepalive_tests},
  {"proxy_apex", run_proxy_apex_tests},
  {"proxy_gold", run_proxy_gold_tests},
  {"dlp", run_dlp_tests},
  {"siem", run_siem_tests},
  {"forensics", run_forensics_tests},
  {"tenant", run_tenant_tests},
  {"hitl", run_hitl_tests},
  {"metering", run_metering_tests},
  {"phase5", run_phase5_integration_tests},
  {"cpp_sdk", run_cpp_sdk_tests},
  {"auditor", run_auditor_tests},
  {"canary", run_canary_tests},
  {"tx", run_tx_tests},
  {"ledger", run_ledger_tests},
  {"budget", run_budget_tests},
  {"anomaly", run_anomaly_tests},
  {"shadow", run_shadow_tests},
  {"license", run_license_tests},
  {"fuzz", run_diff_fuzz_tests},
  {"evo_fuzz", run_evo_fuzz_tests},
  {"soak", run_soak_tests},
};

int main(int argc, char** argv) {
  std::string filter;
  if (argc > 1 && argv[1] != nullptr) filter = argv[1];
  for (const auto& s : kSuites) {
    if (filter.empty() || filter == s.name) {
      g_failures += s.fn();
    }
  }
  if (g_failures > 0) {
    std::fprintf(stderr, "test_suite FAILED (%d failures)\n", g_failures);
    return 1;
  }
  std::printf("test_suite PASS (version=%s, caps=0x%" PRIx32 ")\n",
              bvm_version(), bvm_platform_caps());
  return 0;
}
