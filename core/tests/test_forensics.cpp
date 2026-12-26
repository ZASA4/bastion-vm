#include "bvm_forensics.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

namespace {

void chk_fr(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[forensics]: %s\n", name); ++fails; }
}

}  // namespace

int run_forensics_tests() {
  int fails = 0;
  const uint8_t enc_key[32]{0x11, 0x22, 0x33, 0x44};
  const uint8_t ed_seed[32]{0x55}, pq_seed[32]{0x66};
  std::vector<uint8_t> hpk(BVM_HYBRID_SIG_PK_BYTES), hsk(BVM_HYBRID_SIG_SK_BYTES);
  bvm_hybrid_sig_keygen_derand(ed_seed, pq_seed, hpk.data(), hsk.data());

  bvm_flight_recorder_t* fr = bvm_fr_create(enc_key, hsk.data());
  const uint8_t pol_h[32]{0xab, 0xcd};
  for (uint32_t i = 0; i < 5; ++i) {
    const uint8_t pay[] = "sensitive-tool-args";
    chk_fr(bvm_fr_record(fr, 1000u + i, i, i == 4 ? 1u : 0u, pol_h, pay, sizeof(pay) - 1,
                         "spiffe://bvm.local/ns/ai/sa/worker", "eval") == BVM_OK, "record ev", fails);
  }
  chk_fr(bvm_fr_tenant_quarantined(fr, "bank-x") == 0, "not quarantined yet", fails);

  auto bundle = std::make_unique<bvm_forensic_bundle_t>();
  chk_fr(bvm_fr_contain_and_seal(fr, "bank-x", "mtl_exfil_detected", bundle.get()) == BVM_OK,
         "contain and seal", fails);
  chk_fr(bundle->contain_mask == BVM_FR_CONTAIN_ALL, "all 5 containment steps", fails);
  chk_fr(bvm_fr_tenant_quarantined(fr, "bank-x") == 1, "tenant quarantined", fails);
  chk_fr(std::strstr(bundle->cef_alert, "CEF:0|BastionVM|") != nullptr, "cef alert emitted", fails);

  bvm_flight_event_t evs[16]{}; uint32_t cnt = 0;
  chk_fr(bvm_fr_verify_and_open(enc_key, hpk.data(), "bank-x", bundle.get(), evs, 16, &cnt) == BVM_OK &&
         cnt == 5u && evs[4].mtl_violation == 1u, "verify & decrypt ok", fails);

  // Wrong tenant AAD rejected
  chk_fr(bvm_fr_verify_and_open(enc_key, hpk.data(), "bank-y", bundle.get(), evs, 16, &cnt) == BVM_ERR_AUTH_FAIL,
         "wrong tenant rejected", fails);

  // 1-bit ciphertext tamper rejected
  bundle->ct[0] ^= 1u;
  chk_fr(bvm_fr_verify_and_open(enc_key, hpk.data(), "bank-x", bundle.get(), evs, 16, &cnt) == BVM_ERR_AUTH_FAIL,
         "ct tamper rejected", fails);
  bundle->ct[0] ^= 1u;

  // 1-bit PQ signature tamper rejected
  bundle->hybrid_sig[100] ^= 1u;
  chk_fr(bvm_fr_verify_and_open(enc_key, hpk.data(), "bank-x", bundle.get(), evs, 16, &cnt) == BVM_ERR_AUTH_FAIL,
         "pq sig tamper rejected", fails);

  bvm_fr_destroy(fr);
  return fails;
}
