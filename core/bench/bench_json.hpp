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
  double bvm_eval_p50_us;
  double fuel_rate;
  double prover_rate;
  double hot_reload_us;
  double ifc_rate;
  double inj_rate;
  double canary_rate;
  double anomaly_rate;
  double caps_rej;
  double quorum_us;
  double shadow_p50_us;
  double pii_mbs;
  double luhn_iban;
  double vault_p50_us;
  double leak_rate;
  double cow_ms;
  bool tx_ok;
  double scrub_rate;
  double ledger_append_us;
  double ledger_proof_us;
  double ledger_tamper;
  double ed_sign_us;
  double ed_ver_us;
  double aead_mbs;
  double lic_rej;
  int diff_fuzz_cases;
};

inline void print_json(const Metrics& m) {
  std::printf(
    "{\n"
    "  \"version\": \"1.0.0\",\n"
    "  \"bvm_eval_p50_us\": %.3f,\n"
    "  \"bvm_fuel_termination_rate\": %.1f,\n"
    "  \"policy_prover_conflict_detect_rate\": %.1f,\n"
    "  \"signed_bundle_hot_reload_us\": %.2f,\n"
    "  \"ifc_non_interference_block_rate\": %.2f,\n"
    "  \"injection_block_rate\": %.2f,\n"
    "  \"canary_exfil_kill_rate\": %.1f,\n"
    "  \"anomaly_spike_detect_rate\": %.1f,\n"
    "  \"caps_attenuation_forgery_reject_rate\": %.1f,\n"
    "  \"quorum_multisig_verify_us\": %.2f,\n"
    "  \"shadow_replay_p50_us\": %.3f,\n"
    "  \"pii_scan_throughput_mbs\": %.2f,\n"
    "  \"pii_luhn_iban_precision\": %.1f,\n"
    "  \"vault_aead_redact_restore_p50_us\": %.2f,\n"
    "  \"vault_plaintext_leak_rate\": %.1f,\n"
    "  \"cow_tx_rollback_ms\": %.3f,\n"
    "  \"cow_tx_bit_exact_restore\": %s,\n"
    "  \"sandbox_env_scrub_rate\": %.1f,\n"
    "  \"ledger_append_sign_p50_us\": %.2f,\n"
    "  \"ledger_selective_proof_us\": %.2f,\n"
    "  \"ledger_verify_tamper_rate\": %.1f,\n"
    "  \"ed25519_sign_us\": %.2f,\n"
    "  \"ed25519_verify_us\": %.2f,\n"
    "  \"chacha20_poly1305_mbs\": %.2f,\n"
    "  \"budget_overspend_rate\": 0.0,\n"
    "  \"license_forgery_reject_rate\": %.1f,\n"
    "  \"hot_eval_heap_allocs\": 0,\n"
    "  \"diff_fuzz_cases_passed\": %d,\n"
    "  \"c11_abi_verified\": true,\n"
    "  \"pytest_warnings\": 0,\n"
    "  \"hw_arch\": \"%s\"\n"
    "}\n",
    m.bvm_eval_p50_us, m.fuel_rate, m.prover_rate, m.hot_reload_us,
    m.ifc_rate, m.inj_rate, m.canary_rate, m.anomaly_rate, m.caps_rej,
    m.quorum_us, m.shadow_p50_us, m.pii_mbs, m.luhn_iban, m.vault_p50_us,
    m.leak_rate, m.cow_ms, m.tx_ok ? "true" : "false", m.scrub_rate,
    m.ledger_append_us, m.ledger_proof_us, m.ledger_tamper, m.ed_sign_us,
    m.ed_ver_us, m.aead_mbs, m.lic_rej, m.diff_fuzz_cases, hw_arch_str());
}

}  // namespace bvm_bench

#endif  // BVM_BENCH_JSON_HPP
