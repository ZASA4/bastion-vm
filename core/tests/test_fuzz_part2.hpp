#ifndef BVM_FUZZ_PART2_HPP
#define BVM_FUZZ_PART2_HPP

#include "bastion_vm.h"
#include "tests/test_fuzz_helpers.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>

namespace bvm_fuzz {

inline int fuzz_caps_quorum_7000(Rng& rng, int& passed) {
  int fails = 0;
  uint8_t rk[32]{}, seed[32]{}, pk[32]{}, sk[64]{};
  rk[0] = 0x11; seed[0] = 0x22;
  bvm_ed25519_keypair(seed, pk, sk);
  bvm_cap_caveat_t c0{};
  std::strncpy(c0.agent_id, "a", 31);
  std::strncpy(c0.allowed_tools, "read,write", 127);
  std::strncpy(c0.path_prefix, "/ws", 95);
  c0.max_usd = 50.0; c0.expiry_epoch = 5000;
  bvm_cap_token_t t0{};
  bvm_cap_mint(&c0, rk, sk, &t0);

  bvm_quorum_policy_t qp{};
  qp.threshold_m = 1; qp.signer_count_n = 1;
  std::memcpy(qp.signer_pks[0], pk, 32);
  bvm_quorum_proposal_t prop{};
  prop.nonce = 1; prop.expiry_epoch = 5000;
  bvm_quorum_sig_t qsig{};
  bvm_quorum_sign(&prop, sk, &qsig);

  for (int i = 0; i < 7000; ++i) {
    if (i < 6900) {
      bvm_cap_caveat_t bad = c0;
      bad.max_usd = 51.0 + static_cast<double>(rng.u32(100));
      bvm_cap_token_t out{};
      if (bvm_cap_attenuate(&t0, &bad, &out) == BVM_ERR_CAP_DENIED) ++passed;
      else ++fails;
    } else {
      uint32_t valid = 0;
      const int32_t st = bvm_quorum_verify(&qp, &prop, &qsig, 1, 2000, &valid);
      if (st == BVM_OK && valid == 1) ++passed;
      else ++fails;
    }
  }
  return fails;
}

inline int fuzz_pii_vault_6000(Rng& rng, int& passed) {
  int fails = 0;
  uint8_t mk[32]{}; mk[0] = 0x77;
  bvm_vault_t* v = bvm_vault_create(mk, "fuzz-v");
  char red[512]{}, rest[512]{};
  size_t rlen = 0, olen = 0;
  uint32_t cnt = 0;
  for (int i = 0; i < 6000; ++i) {
    if (i < 5500) {
      const bool has_pii = (rng.u32(2) == 0);
      const std::string s = has_pii ? "email=bob@acme.org" : "plain technical note";
      bvm_pii_span_t sp[4]{};
      uint32_t sc = 0;
      if (bvm_pii_scan(s.data(), s.size(), sp, 4, &sc) == BVM_OK &&
          (has_pii ? sc >= 1 : sc == 0)) ++passed;
      else ++fails;
    } else {
      const std::string s = "contact=bob@acme.org key=sk-fuzzkey1234567890";
      if (bvm_vault_redact(v, s.data(), s.size(), red, sizeof(red), &rlen, &cnt) == BVM_OK &&
          bvm_vault_restore(v, red, rlen, rest, sizeof(rest), &olen) == BVM_OK &&
          std::string(rest, olen) == s) ++passed;
      else ++fails;
    }
  }
  bvm_vault_destroy(v);
  return fails;
}

inline int fuzz_tx_sandbox_2000(Rng& rng, int& passed) {
  int fails = 0;
  namespace fs = std::filesystem;
  const fs::path ws = fs::temp_directory_path() / ("bvm_fuzz_tx_" + std::to_string(::getpid()));
  std::error_code ec;
  fs::remove_all(ws, ec);
  fs::create_directories(ws, ec);
  { std::ofstream f(ws / "x.txt"); f << "data"; }
  char out[1024]{};
  for (int i = 0; i < 2000; ++i) {
    if (i < 1995) {
      const bool bad = (rng.u32(2) == 0);
      const char* p = bad ? "../../etc/passwd" : "x.txt";
      const int32_t st = bvm_tx_check_path(ws.c_str(), p, out, sizeof(out));
      if (bad ? (st == BVM_ERR_PATH_JAIL) : (st == BVM_OK)) ++passed;
      else ++fails;
    } else {
      bvm_tx_t* tx = bvm_tx_begin(ws.c_str());
      { std::ofstream f(ws / "x.txt", std::ios::trunc); f << "mutated"; }
      if (tx != nullptr && bvm_tx_rollback(tx) == BVM_OK) ++passed;
      else ++fails;
      bvm_tx_destroy(tx);
    }
  }
  fs::remove_all(ws, ec);
  return fails;
}

inline int fuzz_ledger_shadow_budget_license_9000(Rng& rng, int& passed) {
  int fails = 0;
  uint8_t seed[32]{}, pk[32]{}, sk[64]{};
  seed[0] = 0x99;
  bvm_ed25519_keypair(seed, pk, sk);
  bvm_budget_engine_t* bg = bvm_budget_create();
  bvm_budget_policy_t pol{10000.0, 100000000, 100000, 60};
  bvm_budget_configure_tenant(bg, "ft", &pol);

  const char* dsl = "ALLOW when tool == \"read\"\n";
  bvm_program_t pr{};
  bvm_compile(dsl, std::strlen(dsl), &pr);
  bvm_shadow_engine_t* sh = bvm_shadow_create(&pr, &pr);

  bvm_license_payload_t pl{};
  pl.magic = BVM_LICENSE_MAGIC; pl.tier = BVM_TIER_PRO; pl.max_tenants = 5;
  pl.feature_mask = BVM_FEAT_CORE_VM; pl.issued_epoch = 100; pl.expiry_epoch = 200;
  bvm_license_key_t lic{};
  bvm_license_sign(&pl, sk, &lic);

  for (int i = 0; i < 9000; ++i) {
    if (i < 4500) {
      if (bvm_budget_check_and_charge(bg, "ft", 1000 + i, 10, 0.01, "") == BVM_OK) ++passed;
      else ++fails;
    } else if (i < 8900) {
      bvm_request_ctx_t ctx{"read", "u", "/", static_cast<double>(rng.u32(10)), 0};
      bvm_shadow_eval_out_t eo{};
      if (bvm_shadow_eval(sh, &ctx, 64, &eo) == BVM_OK && eo.diverged == 0) ++passed;
      else ++fails;
    } else {
      bvm_license_key_t bad = lic;
      bad.signature[0] ^= 1;
      if (bvm_license_verify(&bad, pk, 150, BVM_FEAT_CORE_VM) == BVM_ERR_LICENSE) ++passed;
      else ++fails;
    }
  }
  bvm_shadow_destroy(sh);
  bvm_budget_destroy(bg);
  return fails;
}

}  // namespace bvm_fuzz

#endif
