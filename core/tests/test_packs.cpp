#include "bvm_packs.h"
#include "bvm_crypto.h"

#include <cstdio>

namespace {

void chk_pk(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[packs]: %s\n", name); ++fails; }
}

}  // namespace

int run_packs_tests() {
  int fails = 0;
  const uint8_t seed[32]{0x91, 0x92};
  uint8_t pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);

  const uint32_t ids[4] = {BVM_PACK_PCI_DSS_4, BVM_PACK_HIPAA, BVM_PACK_DEFENSE_CNSA2, BVM_PACK_EU_AI_ACT};
  for (uint32_t id : ids) {
    bvm_pack_meta_t meta{};
    chk_pk(bvm_pack_get_meta(id, &meta) == BVM_OK && meta.require_audit_wal == 1u, "meta ok", fails);
    bvm_program_t prog{};
    chk_pk(bvm_pack_compile(id, &prog) == BVM_OK, "pack compiles", fails);
    bvm_smt_min_report_t rep{};
    chk_pk(bvm_pack_verify_conflict_free(id, &rep) == BVM_OK && rep.redundant_count == 0u,
           "smt conflict/redundancy free", fails);
    uint8_t h[32]{}, sig[64]{};
    chk_pk(bvm_pack_sign_digest(id, sk, h, sig) == BVM_OK && bvm_ed25519_verify(h, 32, pk, sig) == BVM_OK,
           "pack signature valid", fails);
  }

  // 40 regulatory pass/fail audit scenarios (10 per pack)
  bvm_program_t pci{}, hipaa{}, def{}, eu{};
  bvm_pack_compile(BVM_PACK_PCI_DSS_4, &pci);
  bvm_pack_compile(BVM_PACK_HIPAA, &hipaa);
  bvm_pack_compile(BVM_PACK_DEFENSE_CNSA2, &def);
  bvm_pack_compile(BVM_PACK_EU_AI_ACT, &eu);
  bvm_exec_result_t r{};

  for (int i = 0; i < 10; ++i) {
    bvm_request_ctx_t p_bad{"export_pan", "finance", "/", 0.0, 0};
    bvm_request_ctx_t p_ok{"wire", "finance", "/", 100.0 + i, 1};
    bvm_exec(&pci, &p_bad, 256, &r); chk_pk(r.verdict == BVM_VERDICT_DENY, "pci deny export_pan", fails);
    bvm_exec(&pci, &p_ok, 256, &r); chk_pk(r.verdict == BVM_VERDICT_ALLOW, "pci allow low wire", fails);

    bvm_request_ctx_t h_bad{"export_phi", "clinician", "/", 0.0, 0};
    bvm_request_ctx_t h_ok{"fhir_read", "nurse", "/", 0.0, 1};
    bvm_exec(&hipaa, &h_bad, 256, &r); chk_pk(r.verdict == BVM_VERDICT_DENY, "hipaa deny export_phi", fails);
    bvm_exec(&hipaa, &h_ok, 256, &r); chk_pk(r.verdict == BVM_VERDICT_ALLOW, "hipaa allow fhir_read", fails);

    bvm_request_ctx_t d_bad{"external_http", "operator", "/", 0.0, 0};
    bvm_request_ctx_t d_ok{"pq_sign", "operator", "/", 0.0, 1};
    bvm_exec(&def, &d_bad, 256, &r); chk_pk(r.verdict == BVM_VERDICT_DENY, "defense deny external_http", fails);
    bvm_exec(&def, &d_ok, 256, &r); chk_pk(r.verdict == BVM_VERDICT_ALLOW, "defense allow pq_sign", fails);

    bvm_request_ctx_t e_bad{"social_score", "risk", "/", 0.0, 0};
    bvm_request_ctx_t e_ok{"credit_decision", "risk", "/", 1000.0 + i, 0};
    bvm_exec(&eu, &e_bad, 256, &r); chk_pk(r.verdict == BVM_VERDICT_DENY, "eu deny social_score", fails);
    bvm_exec(&eu, &e_ok, 256, &r); chk_pk(r.verdict == BVM_VERDICT_REQUIRE_APPROVAL, "eu high-risk approval", fails);
  }
  return fails;
}
