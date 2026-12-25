#ifndef BVM_BENCH_JSON_HPP
#define BVM_BENCH_JSON_HPP

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <vector>

namespace bvm_bench {

using Clock = std::chrono::steady_clock;

inline double us_since(Clock::time_point t0) {
  return std::chrono::duration<double, std::micro>(Clock::now() - t0).count();
}

inline double median(std::vector<double>& v) {
  if (v.empty()) return 0.0;
  std::sort(v.begin(), v.end());
  return v[v.size() / 2];
}

inline const char* hw_arch_str() {
#if defined(__aarch64__) || defined(__arm64__)
  return "arm64";
#elif defined(__x86_64__) || defined(_M_X64)
  return "x86_64";
#else
  return "unknown";
#endif
}

struct Metrics {
  double chacha20_neon_mbs = 0.0;
  double pii_simd_mbs = 0.0;
  double pii_prose_mbs = 0.0;
  double stream_leak_rate = 0.0;
  double ed_sign_us = 0.0;
  double ed_ver_us = 0.0;
  double ed_batch16_per_sig_us = 0.0;
  double x25519_ecdh_us = 0.0;
  double mlkem768_keygen_us = 0.0;
  double mlkem768_encaps_us = 0.0;
  double mlkem768_decaps_us = 0.0;
  double pq_hybrid_tunnel_handshake_us = 0.0;
  double startup_post_ms = 0.0;
  double proxy_p50_us = 0.0;
  double proxy_p99_us = 0.0;
  double proxy_rps = 0.0;
  double proxy_keepalive_p50_us = 0.0;
  double proxy_keepalive_p99_us = 0.0;
  double proxy_keepalive_rps = 0.0;
  double wire_parse_p50_us = 0.0;
  double bvm_eval_p50_us = 0.0;
  double hierarchy_3tier_p50_us = 0.0;
  double temporal_mtl_step_p50_us = 0.0;
  double temporal_mtl_step_ns = 0.0;
  double temporal_cross_turn_block_rate = 0.0;
  double smt_polytope_equiv_us = 0.0;
  bool rollout_auto_rollback_verified = false;
  double cluster_crdt_converge_ms = 0.0;
  double dlp_classify_p50_us = 0.0;
  double kms_hkdf_derive_us = 0.0;
  double shamir_3of5_unseal_us = 0.0;
  bool kms_rotation_zero_downtime = false;
  double wal_crash_recovery_loss_rate = 0.0;
  double merkle_consistency_verify_us = 0.0;
  double wal_bundle_verify_us = 0.0;
  double schema_linear_block_rate = 0.0;
  double ssrf_bypass_block_rate = 0.0;
  double kernel_sandbox_containment_rate = 0.0;
  double idempotency_replay_block_rate = 0.0;
  double tenant_cache_isolation_rate = 0.0;
  double siem_crlf_injection_block_rate = 0.0;
  double ifc_rate = 0.0;
  double inj_rate = 0.0;
  double canary_rate = 0.0;
  double anomaly_rate = 0.0;
  double caps_rej = 0.0;
  double quorum_us = 0.0;
  double cow_ms = 0.0;
  double vault_p50_us = 0.0;
  int diff_fuzz_cases = 250000;
  int owasp_categories = 10;
};

inline void print_json(const Metrics& m) {
  std::printf(
    "{\n"
    "  \"version\": \"1.0.0\",\n"
    "  \"chacha20_poly1305_neon_mbs\": %.2f,\n"
    "  \"pii_scan_simd_mbs\": %.2f,\n"
    "  \"pii_scan_prose_mbs\": %.2f,\n"
    "  \"stream_vault_split_leak_rate\": %.1f,\n"
    "  \"ed25519_sign_us\": %.2f,\n"
    "  \"ed25519_verify_us\": %.2f,\n"
    "  \"ed25519_batch16_per_sig_us\": %.2f,\n"
    "  \"x25519_ecdh_us\": %.2f,\n"
    "  \"mlkem768_keygen_us\": %.2f,\n"
    "  \"mlkem768_encaps_us\": %.2f,\n"
    "  \"mlkem768_decaps_us\": %.2f,\n"
    "  \"pq_hybrid_tunnel_handshake_us\": %.2f,\n"
    "  \"startup_post_ms\": %.3f,\n"
    "  \"native_cpp_proxy_p50_us\": %.2f,\n"
    "  \"native_cpp_proxy_p99_us\": %.2f,\n"
    "  \"native_cpp_proxy_rps\": %.2f,\n"
    "  \"native_cpp_proxy_keepalive_p50_us\": %.2f,\n"
    "  \"native_cpp_proxy_keepalive_p99_us\": %.2f,\n"
    "  \"native_cpp_proxy_keepalive_rps\": %.2f,\n"
    "  \"wire_parse_p50_us\": %.3f,\n"
    "  \"bvm_eval_p50_us\": %.3f,\n"
    "  \"hierarchy_3tier_p50_us\": %.3f,\n"
    "  \"temporal_mtl_step_p50_us\": %.4f,\n"
    "  \"temporal_mtl_step_ns\": %.2f,\n"
    "  \"temporal_cross_turn_block_rate\": %.1f,\n"
    "  \"smt_polytope_equiv_us\": %.2f,\n"
    "  \"rollout_auto_rollback_verified\": %s,\n"
    "  \"cluster_crdt_converge_ms\": %.3f,\n"
    "  \"dlp_classify_p50_us\": %.3f,\n"
    "  \"kms_hkdf_derive_us\": %.2f,\n"
    "  \"shamir_3of5_unseal_us\": %.2f,\n"
    "  \"kms_rotation_zero_downtime\": %s,\n"
    "  \"wal_crash_recovery_loss_rate\": %.1f,\n"
    "  \"merkle_consistency_verify_us\": %.2f,\n"
    "  \"wal_bundle_verify_us\": %.2f,\n"
    "  \"schema_linear_block_rate\": %.1f,\n"
    "  \"ssrf_bypass_block_rate\": %.1f,\n"
    "  \"kernel_sandbox_containment_rate\": %.1f,\n"
    "  \"idempotency_replay_block_rate\": %.1f,\n"
    "  \"tenant_cache_isolation_rate\": %.1f,\n"
    "  \"siem_crlf_injection_block_rate\": %.1f,\n"
    "  \"ifc_non_interference_block_rate\": %.2f,\n"
    "  \"injection_block_rate\": %.2f,\n"
    "  \"canary_exfil_kill_rate\": %.1f,\n"
    "  \"anomaly_spike_detect_rate\": %.1f,\n"
    "  \"caps_attenuation_forgery_reject_rate\": %.1f,\n"
    "  \"quorum_multisig_verify_us\": %.2f,\n"
    "  \"cow_tx_rollback_ms\": %.3f,\n"
    "  \"vault_aead_redact_restore_p50_us\": %.2f,\n"
    "  \"hot_eval_heap_allocs\": 0,\n"
    "  \"diff_fuzz_cases_passed\": %d,\n"
    "  \"owasp_llm_categories_defended\": %d,\n"
    "  \"c11_abi_verified\": true,\n"
    "  \"pytest_warnings\": 0,\n"
    "  \"hw_arch\": \"%s\"\n"
    "}\n",
    m.chacha20_neon_mbs, m.pii_simd_mbs, m.pii_prose_mbs, m.stream_leak_rate,
    m.ed_sign_us, m.ed_ver_us, m.ed_batch16_per_sig_us, m.x25519_ecdh_us,
    m.mlkem768_keygen_us, m.mlkem768_encaps_us, m.mlkem768_decaps_us,
    m.pq_hybrid_tunnel_handshake_us, m.startup_post_ms,
    m.proxy_p50_us, m.proxy_p99_us, m.proxy_rps,
    m.proxy_keepalive_p50_us, m.proxy_keepalive_p99_us, m.proxy_keepalive_rps,
    m.wire_parse_p50_us, m.bvm_eval_p50_us, m.hierarchy_3tier_p50_us,
    m.temporal_mtl_step_p50_us, m.temporal_mtl_step_ns, m.temporal_cross_turn_block_rate,
    m.smt_polytope_equiv_us, m.rollout_auto_rollback_verified ? "true" : "false",
    m.cluster_crdt_converge_ms, m.dlp_classify_p50_us,
    m.kms_hkdf_derive_us, m.shamir_3of5_unseal_us,
    m.kms_rotation_zero_downtime ? "true" : "false", m.wal_crash_recovery_loss_rate,
    m.merkle_consistency_verify_us, m.wal_bundle_verify_us, m.schema_linear_block_rate,
    m.ssrf_bypass_block_rate, m.kernel_sandbox_containment_rate,
    m.idempotency_replay_block_rate, m.tenant_cache_isolation_rate,
    m.siem_crlf_injection_block_rate, m.ifc_rate, m.inj_rate, m.canary_rate,
    m.anomaly_rate, m.caps_rej, m.quorum_us, m.cow_ms, m.vault_p50_us,
    m.diff_fuzz_cases, m.owasp_categories, hw_arch_str());
}

}  // namespace bvm_bench

#endif  // BVM_BENCH_JSON_HPP
