#include "bvm_metering.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {
int g_fail = 0;
void chk(bool c, const char* m) {
  if (!c) {
    std::fprintf(stderr, "FAIL[metering]: %s\n", m);
    ++g_fail;
  }
}
}  // namespace

int run_metering_tests() {
  g_fail = 0;
  uint8_t seed[32]{}, pk[32]{}, sk[64]{};
  for (size_t i = 0; i < 32; ++i) seed[i] = static_cast<uint8_t>(0x31u + i);
  chk(bvm_ed25519_keypair(seed, pk, sk) == BVM_OK, "ed25519 keypair");

  bvm_meter_ledger_t* l = bvm_meter_create(sk);
  chk(l != nullptr, "ledger create");

  bvm_decimal_t cloud_unit{}, local_unit{}, equiv_unit{};
  chk(bvm_dec_parse("0.100000", 8, &cloud_unit) == BVM_OK, "parse cloud 0.1");
  chk(bvm_dec_parse("0.001250", 8, &local_unit) == BVM_OK, "parse local 0.00125");
  chk(bvm_dec_parse("0.200000", 8, &equiv_unit) == BVM_OK, "parse equiv 0.2");

  /* 1,000 multi-tenant records: 500 cloud (tenant-a) + 500 local (tenant-b). */
  for (int i = 0; i < 1000; ++i) {
    bvm_meter_record_t r{};
    const bool is_a = (i % 2) == 0;
    std::snprintf(r.tenant_id, sizeof(r.tenant_id), "%s", is_a ? "tenant-a" : "tenant-b");
    r.tier = is_a ? BVM_METER_TIER_CLOUD : BVM_METER_TIER_LOCAL;
    r.input_tokens = is_a ? 1000u : 500u;
    r.output_tokens = is_a ? 200u : 150u;
    r.actual_cost = is_a ? cloud_unit : local_unit;
    r.cloud_equiv = is_a ? cloud_unit : equiv_unit;
    r.ts_unix_s = 1760000000ull + static_cast<uint64_t>(i);
    chk(bvm_meter_record(l, &r) == BVM_OK, "record");
  }

  /* Verify exact penny/micro-USD accuracy:
   * tenant-a: 500 * 0.1 = 50.000000, savings = 0.000000
   * tenant-b: 500 * 0.001250 = 0.625000, equiv = 100.000000, savings = 99.375000
   * all (*):  cost = 50.625000, equiv = 150.000000, savings = 99.375000 */
  bvm_meter_statement_t sa{}, sb{}, sall{};
  chk(bvm_meter_export_statement(l, "tenant-a", &sa) == BVM_OK, "export a");
  chk(bvm_meter_export_statement(l, "tenant-b", &sb) == BVM_OK, "export b");
  chk(bvm_meter_export_statement(l, "*", &sall) == BVM_OK, "export all");
  chk(bvm_meter_verify_statement(&sa, pk) == BVM_OK, "verify a");
  chk(bvm_meter_verify_statement(&sb, pk) == BVM_OK, "verify b");
  chk(bvm_meter_verify_statement(&sall, pk) == BVM_OK, "verify all");

  bvm_decimal_t exp_a{}, exp_b_cost{}, exp_b_save{}, exp_all_cost{}, exp_all_equiv{};
  bvm_dec_parse("50.000000", 9, &exp_a);
  bvm_dec_parse("0.625000", 8, &exp_b_cost);
  bvm_dec_parse("99.375000", 9, &exp_b_save);
  bvm_dec_parse("50.625000", 9, &exp_all_cost);
  bvm_dec_parse("150.000000", 10, &exp_all_equiv);
  chk(sa.record_count == 500 && sa.cloud_calls == 500 && sa.local_calls == 0, "counts a");
  chk(sb.record_count == 500 && sb.local_calls == 500 && sb.cloud_calls == 0, "counts b");
  chk(bvm_dec_cmp(&sa.total_cost, &exp_a) == 0, "exact a cost 50.0");
  chk(bvm_dec_cmp(&sb.total_cost, &exp_b_cost) == 0, "exact b cost 0.625");
  chk(bvm_dec_cmp(&sb.total_savings, &exp_b_save) == 0, "exact b savings 99.375");
  chk(bvm_dec_cmp(&sall.total_cost, &exp_all_cost) == 0, "exact all cost 50.625");
  chk(bvm_dec_cmp(&sall.total_cloud_equiv, &exp_all_equiv) == 0, "exact all equiv 150.0");
  chk(bvm_dec_cmp(&sall.total_savings, &exp_b_save) == 0, "exact all savings 99.375");

  char json[1024]{}; size_t jlen = 0;
  chk(bvm_meter_format_json(&sall, json, sizeof(json), &jlen) == BVM_OK, "format json");
  chk(jlen > 64 && std::strstr(json, "99.375000") != nullptr, "json contains exact savings");

  /* Tamper detection: amount, count, digest, sig, wrong pk. */
  bvm_meter_statement_t bad = sall;
  bad.total_savings.lo += 1;
  chk(bvm_meter_verify_statement(&bad, pk) == BVM_ERR_TAMPERED, "tamper savings rejected");
  bad = sall;
  bad.record_count += 1;
  chk(bvm_meter_verify_statement(&bad, pk) == BVM_ERR_TAMPERED, "tamper count rejected");
  bad = sall;
  bad.sig[0] ^= 0x01;
  chk(bvm_meter_verify_statement(&bad, pk) == BVM_ERR_TAMPERED, "tamper sig rejected");
  uint8_t wrong_pk[32]{};
  std::memcpy(wrong_pk, pk, 32);
  wrong_pk[0] ^= 0x80;
  chk(bvm_meter_verify_statement(&sall, wrong_pk) == BVM_ERR_TAMPERED, "wrong pk rejected");

  /* Negative cost rejected. */
  bvm_meter_record_t neg{};
  std::snprintf(neg.tenant_id, sizeof(neg.tenant_id), "%s", "tenant-c");
  neg.tier = BVM_METER_TIER_CLOUD;
  bvm_dec_parse("-0.01", 5, &neg.actual_cost);
  chk(bvm_meter_record(l, &neg) == BVM_ERR_INVALID_ARG, "negative cost rejected");

  bvm_meter_destroy(l);
  return g_fail;
}
