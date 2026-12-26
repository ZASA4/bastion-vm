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

static void test_core_abi() {
  check(std::strcmp(bvm_version(), "1.0.0") == 0, "bvm_version == 1.0.0");
  check(bvm_abi_version() == 1u, "bvm_abi_version == 1");
  const uint32_t caps = bvm_platform_caps();
  check((caps & BVM_CAP_PTHREAD) != 0u, "cap pthread");
  check((caps & BVM_CAP_POSIX_SETRLIMIT) != 0u, "cap setrlimit");
  check(std::strcmp(bvm_status_str(BVM_OK), "OK") == 0, "status OK");
  check(std::strcmp(bvm_status_str(BVM_ERR_FUEL_EXHAUSTED), "FUEL_EXHAUSTED") == 0,
        "status FUEL_EXHAUSTED");
  check(std::strcmp(bvm_status_str(999), "UNKNOWN") == 0, "status UNKNOWN");
}

int run_crypto_tests();
int run_aes_gcm_tests();
int run_pqc_tests();
int run_mldsa_tests();
int run_zk_proof_tests();
int run_tunnel_tests();
int run_tls13_tests();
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
int run_bundle_tests();
int run_prover_tests();
int run_ifc_tests();
int run_auth_tests();
int run_injection_tests();
int run_ast_guard_tests();
int run_i18n_deep_tests();
int run_mcp_pin_tests();
int run_phase4_integration_tests();
int run_caps_tests();
int run_quorum_tests();
int run_vault_tests();
int run_stream_vault_tests();
int run_kms_tests();
int run_enclave_mem_tests();
int run_wal_tests();
int run_temporal_tests();
int run_hierarchy_tests();
int run_schema_tests();
int run_ssrf_tests();
int run_sandbox_kernel_tests();
int run_wire_tests();
int run_ws_h2_tests();
int run_cache_tests();
int run_net_proxy_tests();
int run_proxy_load_tests();
int run_sse_keepalive_tests();
int run_dlp_tests();
int run_siem_tests();
int run_forensics_tests();
int run_tenant_tests();
int run_hitl_tests();
int run_canary_tests();
int run_tx_tests();
int run_ledger_tests();
int run_budget_tests();
int run_anomaly_tests();
int run_shadow_tests();
int run_license_tests();
int run_diff_fuzz_tests();

int main(int argc, char** argv) {
  std::string filter;
  if (argc > 1 && argv[1] != nullptr) {
    filter = argv[1];
  }
  if (filter.empty() || filter == "core") {
    test_core_abi();
  }
  if (filter.empty() || filter == "crypto") {
    g_failures += run_crypto_tests();
  }
  if (filter.empty() || filter == "aes_gcm") {
    g_failures += run_aes_gcm_tests();
  }
  if (filter.empty() || filter == "pqc") {
    g_failures += run_pqc_tests();
  }
  if (filter.empty() || filter == "mldsa") {
    g_failures += run_mldsa_tests();
  }
  if (filter.empty() || filter == "zk") {
    g_failures += run_zk_proof_tests();
  }
  if (filter.empty() || filter == "tunnel") {
    g_failures += run_tunnel_tests();
  }
  if (filter.empty() || filter == "tls13") {
    g_failures += run_tls13_tests();
  }
  if (filter.empty() || filter == "post") {
    g_failures += run_post_tests();
  }
  if (filter.empty() || filter == "cluster") {
    g_failures += run_cluster_tests();
  }
  if (filter.empty() || filter == "raft") {
    g_failures += run_raft_tests();
  }
  if (filter.empty() || filter == "dst") {
    g_failures += run_dst_chaos_tests();
  }
  if (filter.empty() || filter == "shm_ipc") {
    g_failures += run_shm_ipc_tests();
  }
  if (filter.empty() || filter == "rollout") {
    g_failures += run_rollout_tests();
  }
  if (filter.empty() || filter == "smt") {
    g_failures += run_smt_prover_tests();
  }
  if (filter.empty() || filter == "packs") {
    g_failures += run_packs_tests();
  }
  if (filter.empty() || filter == "vm") {
    g_failures += run_vm_tests();
  }
  if (filter.empty() || filter == "jit_vm") {
    g_failures += run_jit_vm_tests();
  }
  if (filter.empty() || filter == "bundle") {
    g_failures += run_bundle_tests();
  }
  if (filter.empty() || filter == "prover") {
    g_failures += run_prover_tests();
  }
  if (filter.empty() || filter == "ifc") {
    g_failures += run_ifc_tests();
  }
  if (filter.empty() || filter == "auth") {
    g_failures += run_auth_tests();
  }
  if (filter.empty() || filter == "injection") {
    g_failures += run_injection_tests();
  }
  if (filter.empty() || filter == "ast_guard") {
    g_failures += run_ast_guard_tests();
  }
  if (filter.empty() || filter == "i18n_deep") {
    g_failures += run_i18n_deep_tests();
  }
  if (filter.empty() || filter == "mcp_pin") {
    g_failures += run_mcp_pin_tests();
  }
  if (filter.empty() || filter == "phase4") {
    g_failures += run_phase4_integration_tests();
  }
  if (filter.empty() || filter == "caps") {
    g_failures += run_caps_tests();
  }
  if (filter.empty() || filter == "quorum") {
    g_failures += run_quorum_tests();
  }
  if (filter.empty() || filter == "vault") {
    g_failures += run_vault_tests();
  }
  if (filter.empty() || filter == "stream_vault") {
    g_failures += run_stream_vault_tests();
  }
  if (filter.empty() || filter == "kms") {
    g_failures += run_kms_tests();
  }
  if (filter.empty() || filter == "enclave_mem") {
    g_failures += run_enclave_mem_tests();
  }
  if (filter.empty() || filter == "wal") {
    g_failures += run_wal_tests();
  }
  if (filter.empty() || filter == "temporal") {
    g_failures += run_temporal_tests();
  }
  if (filter.empty() || filter == "hierarchy") {
    g_failures += run_hierarchy_tests();
  }
  if (filter.empty() || filter == "schema") {
    g_failures += run_schema_tests();
  }
  if (filter.empty() || filter == "ssrf") {
    g_failures += run_ssrf_tests();
  }
  if (filter.empty() || filter == "sandbox_kernel") {
    g_failures += run_sandbox_kernel_tests();
  }
  if (filter.empty() || filter == "wire") {
    g_failures += run_wire_tests();
  }
  if (filter.empty() || filter == "ws_h2") {
    g_failures += run_ws_h2_tests();
  }
  if (filter.empty() || filter == "cache") {
    g_failures += run_cache_tests();
  }
  if (filter.empty() || filter == "net_proxy") {
    g_failures += run_net_proxy_tests();
  }
  if (filter.empty() || filter == "proxy_load") {
    g_failures += run_proxy_load_tests();
  }
  if (filter.empty() || filter == "sse_ka") {
    g_failures += run_sse_keepalive_tests();
  }
  if (filter.empty() || filter == "dlp") {
    g_failures += run_dlp_tests();
  }
  if (filter.empty() || filter == "siem") {
    g_failures += run_siem_tests();
  }
  if (filter.empty() || filter == "forensics") {
    g_failures += run_forensics_tests();
  }
  if (filter.empty() || filter == "tenant") {
    g_failures += run_tenant_tests();
  }
  if (filter.empty() || filter == "hitl") {
    g_failures += run_hitl_tests();
  }
  if (filter.empty() || filter == "canary") {
    g_failures += run_canary_tests();
  }
  if (filter.empty() || filter == "tx") {
    g_failures += run_tx_tests();
  }
  if (filter.empty() || filter == "ledger") {
    g_failures += run_ledger_tests();
  }
  if (filter.empty() || filter == "budget") {
    g_failures += run_budget_tests();
  }
  if (filter.empty() || filter == "anomaly") {
    g_failures += run_anomaly_tests();
  }
  if (filter.empty() || filter == "shadow") {
    g_failures += run_shadow_tests();
  }
  if (filter.empty() || filter == "license") {
    g_failures += run_license_tests();
  }
  if (filter.empty() || filter == "fuzz") {
    g_failures += run_diff_fuzz_tests();
  }
  if (g_failures > 0) {
    std::fprintf(stderr, "test_suite FAILED (%d failures)\n", g_failures);
    return 1;
  }
  std::printf("test_suite PASS (version=%s, caps=0x%" PRIx32 ")\n",
              bvm_version(), bvm_platform_caps());
  return 0;
}
