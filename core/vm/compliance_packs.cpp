#include "bvm_packs.h"
#include "bvm_crypto.h"

#include <cstring>

namespace {

static const char kPciDsl[] =
    "DENY when tool == \"export_pan\"\n"
    "DENY when tool == \"shell\" and amount > 0\n"
    "REQUIRE_APPROVAL when tool == \"wire\" and amount > 1000\n"
    "ALLOW when tool == \"wire\" and role in [\"finance\"] and amount <= 1000 and taint_level <= 1\n"
    "ALLOW when tool == \"read_masked\" and path_under \"/pci/masked\" and taint_level <= 1\n";

static const char kHipaaDsl[] =
    "DENY when tool == \"export_phi\"\n"
    "DENY when tool == \"llm_cloud\" and taint_level <= 0\n"
    "REQUIRE_APPROVAL when tool == \"fhir_bulk\" and role in [\"clinician\"]\n"
    "ALLOW when tool == \"fhir_read\" and role in [\"clinician\", \"nurse\"] and taint_level <= 1\n"
    "ALLOW when tool == \"audit_log\" and role in [\"compliance\"]\n";

static const char kDefenseDsl[] =
    "DENY when tool == \"shell\"\n"
    "DENY when tool == \"external_http\"\n"
    "REQUIRE_APPROVAL when tool == \"declassify\" and role in [\"sso\"]\n"
    "ALLOW when tool == \"local_infer\" and path_under \"/classified/enclave\" and taint_level <= 2\n"
    "ALLOW when tool == \"pq_sign\" and role in [\"operator\"] and taint_level <= 1\n";

static const char kEuAiDsl[] =
    "DENY when tool == \"social_score\"\n"
    "DENY when tool == \"biometric_mass\"\n"
    "REQUIRE_APPROVAL when tool == \"credit_decision\" and amount > 500\n"
    "ALLOW when tool == \"explain_model\" and role in [\"auditor\", \"risk\"]\n"
    "ALLOW when tool == \"chat\" and taint_level <= 1 and amount <= 500\n";

bvm_smt_rule_t make_rule(uint32_t tool, uint32_t role_m, uint32_t taint_m,
                         uint8_t verdict, double lo, double hi) {
  bvm_smt_rule_t r{};
  r.tool_id = tool; r.role_mask = role_m; r.taint_mask = taint_m;
  r.verdict = verdict; r.lo_inclusive = 1u; r.hi_inclusive = 1u;
  r.amount_lo = lo; r.amount_hi = hi;
  return r;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_pack_get_meta(uint32_t pack_id, bvm_pack_meta_t* out) {
  if (!out) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  out->pack_id = pack_id;
  out->require_pii_vault = 1u;
  out->require_audit_wal = 1u;
  switch (pack_id) {
    case BVM_PACK_PCI_DSS_4:
      std::strncpy(out->name, "PCI-DSS 4.0", sizeof(out->name) - 1u);
      std::strncpy(out->standard_ref, "PCI-DSS-v4.0-Req3-Req10", sizeof(out->standard_ref) - 1u);
      out->require_mtls = 1u;
      return BVM_OK;
    case BVM_PACK_HIPAA:
      std::strncpy(out->name, "HIPAA", sizeof(out->name) - 1u);
      std::strncpy(out->standard_ref, "45-CFR-164.312-Security-Rule", sizeof(out->standard_ref) - 1u);
      out->require_mtls = 1u;
      return BVM_OK;
    case BVM_PACK_DEFENSE_CNSA2:
      std::strncpy(out->name, "ITAR/CNSA-2.0", sizeof(out->name) - 1u);
      std::strncpy(out->standard_ref, "NSA-CNSA-2.0-ITAR-22CFR", sizeof(out->standard_ref) - 1u);
      out->require_pq_crypto = 1u;
      out->require_mtls = 1u;
      return BVM_OK;
    case BVM_PACK_EU_AI_ACT:
      std::strncpy(out->name, "EU AI Act", sizeof(out->name) - 1u);
      std::strncpy(out->standard_ref, "EU-2024-1689-HighRisk-Art14", sizeof(out->standard_ref) - 1u);
      return BVM_OK;
    default:
      return BVM_ERR_NOT_FOUND;
  }
}

BVM_API int32_t bvm_pack_get_dsl(uint32_t pack_id, const char** out_dsl, size_t* out_len) {
  if (!out_dsl || !out_len) return BVM_ERR_INVALID_ARG;
  switch (pack_id) {
    case BVM_PACK_PCI_DSS_4:     *out_dsl = kPciDsl;     *out_len = sizeof(kPciDsl) - 1u;     return BVM_OK;
    case BVM_PACK_HIPAA:         *out_dsl = kHipaaDsl;   *out_len = sizeof(kHipaaDsl) - 1u;   return BVM_OK;
    case BVM_PACK_DEFENSE_CNSA2: *out_dsl = kDefenseDsl; *out_len = sizeof(kDefenseDsl) - 1u; return BVM_OK;
    case BVM_PACK_EU_AI_ACT:     *out_dsl = kEuAiDsl;    *out_len = sizeof(kEuAiDsl) - 1u;    return BVM_OK;
    default: return BVM_ERR_NOT_FOUND;
  }
}

BVM_API int32_t bvm_pack_compile(uint32_t pack_id, bvm_program_t* out_prog) {
  const char* dsl = nullptr; size_t len = 0;
  const int32_t rc = bvm_pack_get_dsl(pack_id, &dsl, &len);
  if (rc != BVM_OK) return rc;
  return bvm_compile(dsl, len, out_prog);
}

BVM_API int32_t bvm_pack_get_smt(uint32_t pack_id, bvm_smt_policy_t* out_smt) {
  if (!out_smt) return BVM_ERR_INVALID_ARG;
  std::memset(out_smt, 0, sizeof(*out_smt));
  out_smt->mode = BVM_SMT_DENY_OVERRIDES;
  out_smt->default_verdict = BVM_SMT_DENY;
  switch (pack_id) {
    case BVM_PACK_PCI_DSS_4:
      out_smt->rules[out_smt->rule_count++] = make_rule(1u, 1u, 0x3u, BVM_SMT_ALLOW, 0.0, 1000.0);
      out_smt->rules[out_smt->rule_count++] = make_rule(1u, 1u, 0x3u, BVM_SMT_REQUIRE_APPROVAL, 1000.01, 1e9);
      out_smt->rules[out_smt->rule_count++] = make_rule(2u, BVM_SMT_WILDCARD, 0x3u, BVM_SMT_ALLOW, 0.0, 0.0);
      return BVM_OK;
    case BVM_PACK_HIPAA:
      out_smt->rules[out_smt->rule_count++] = make_rule(10u, 0x3u, 0x3u, BVM_SMT_ALLOW, 0.0, 1e6);
      out_smt->rules[out_smt->rule_count++] = make_rule(11u, 0x1u, 0x3u, BVM_SMT_REQUIRE_APPROVAL, 0.0, 1e6);
      out_smt->rules[out_smt->rule_count++] = make_rule(12u, 0x4u, BVM_SMT_WILDCARD, BVM_SMT_ALLOW, 0.0, 1e6);
      return BVM_OK;
    case BVM_PACK_DEFENSE_CNSA2:
      out_smt->rules[out_smt->rule_count++] = make_rule(20u, 0x1u, 0x7u, BVM_SMT_ALLOW, 0.0, 1e6);
      out_smt->rules[out_smt->rule_count++] = make_rule(21u, 0x2u, 0x3u, BVM_SMT_ALLOW, 0.0, 1e6);
      out_smt->rules[out_smt->rule_count++] = make_rule(22u, 0x4u, BVM_SMT_WILDCARD, BVM_SMT_REQUIRE_APPROVAL, 0.0, 1e6);
      return BVM_OK;
    case BVM_PACK_EU_AI_ACT:
      out_smt->rules[out_smt->rule_count++] = make_rule(30u, 0x3u, 0x3u, BVM_SMT_ALLOW, 0.0, 500.0);
      out_smt->rules[out_smt->rule_count++] = make_rule(31u, 0x3u, 0x3u, BVM_SMT_REQUIRE_APPROVAL, 500.01, 1e9);
      out_smt->rules[out_smt->rule_count++] = make_rule(32u, 0x4u, BVM_SMT_WILDCARD, BVM_SMT_ALLOW, 0.0, 1e6);
      return BVM_OK;
    default:
      return BVM_ERR_NOT_FOUND;
  }
}

BVM_API int32_t bvm_pack_verify_conflict_free(uint32_t pack_id, bvm_smt_min_report_t* out_rep) {
  bvm_smt_policy_t smt{};
  const int32_t rc = bvm_pack_get_smt(pack_id, &smt);
  if (rc != BVM_OK) return rc;
  return bvm_smt_find_redundant(&smt, out_rep);
}

BVM_API int32_t bvm_pack_sign_digest(uint32_t pack_id, const uint8_t sk[64],
                                     uint8_t out_hash[32], uint8_t out_sig[64]) {
  if (!sk || !out_hash || !out_sig) return BVM_ERR_INVALID_ARG;
  const char* dsl = nullptr; size_t len = 0;
  const int32_t rc = bvm_pack_get_dsl(pack_id, &dsl, &len);
  if (rc != BVM_OK) return rc;
  bvm_sha256(reinterpret_cast<const uint8_t*>(dsl), len, out_hash);
  return bvm_ed25519_sign(out_hash, 32, sk, out_sig);
}

}  // extern "C"
