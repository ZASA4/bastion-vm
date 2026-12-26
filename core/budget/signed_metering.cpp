#include "bvm_metering.h"
#include "bvm_crypto.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>

namespace {

struct TenantTotals {
  uint64_t record_count = 0;
  uint64_t in_tok = 0;
  uint64_t out_tok = 0;
  uint64_t cloud_calls = 0;
  uint64_t local_calls = 0;
  bvm_decimal_t total_cost{};
  bvm_decimal_t total_cloud_equiv{};
  uint64_t start_s = 0;
  uint64_t end_s = 0;
};

void copy_cstr(char* dst, size_t cap, const char* src) {
  if (cap == 0) return;
  std::memset(dst, 0, cap);
  if (src == nullptr) return;
  const size_t n = std::min(cap - 1, std::strlen(src));
  if (n > 0) std::memcpy(dst, src, n);
}

void put_u64_le(uint8_t* dst, uint64_t v) {
  for (int i = 0; i < 8; ++i) dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}

void compute_stmt_digest(const bvm_meter_statement_t* s, uint8_t out[32]) {
  uint8_t buf[256]{};
  size_t off = 0;
  std::memcpy(buf + off, "BVM_METER_V1", 12); off += 12;
  std::memcpy(buf + off, s->tenant_id, 64); off += 64;
  put_u64_le(buf + off, s->record_count); off += 8;
  put_u64_le(buf + off, s->total_input_tokens); off += 8;
  put_u64_le(buf + off, s->total_output_tokens); off += 8;
  put_u64_le(buf + off, s->cloud_calls); off += 8;
  put_u64_le(buf + off, s->local_calls); off += 8;
  put_u64_le(buf + off, static_cast<uint64_t>(s->total_cost.hi)); off += 8;
  put_u64_le(buf + off, s->total_cost.lo); off += 8;
  put_u64_le(buf + off, static_cast<uint64_t>(s->total_cloud_equiv.hi)); off += 8;
  put_u64_le(buf + off, s->total_cloud_equiv.lo); off += 8;
  put_u64_le(buf + off, static_cast<uint64_t>(s->total_savings.hi)); off += 8;
  put_u64_le(buf + off, s->total_savings.lo); off += 8;
  put_u64_le(buf + off, s->period_start_s); off += 8;
  put_u64_le(buf + off, s->period_end_s); off += 8;
  bvm_sha256(buf, off, out);
}

void merge_totals(TenantTotals& dst, const TenantTotals& src, bool& init_ok) {
  if (src.record_count == 0) return;
  dst.record_count += src.record_count;
  dst.in_tok += src.in_tok;
  dst.out_tok += src.out_tok;
  dst.cloud_calls += src.cloud_calls;
  dst.local_calls += src.local_calls;
  bvm_decimal_t c{}, e{};
  if (bvm_dec_add(&dst.total_cost, &src.total_cost, &c) != BVM_OK ||
      bvm_dec_add(&dst.total_cloud_equiv, &src.total_cloud_equiv, &e) != BVM_OK) {
    init_ok = false;
    return;
  }
  dst.total_cost = c;
  dst.total_cloud_equiv = e;
  if (dst.start_s == 0 || src.start_s < dst.start_s) dst.start_s = src.start_s;
  if (src.end_s > dst.end_s) dst.end_s = src.end_s;
}

void hex_encode_bytes(const uint8_t* in, size_t len, char* out) {
  static const char H[] = "0123456789abcdef";
  for (size_t i = 0; i < len; ++i) {
    out[i * 2] = H[(in[i] >> 4) & 0xf];
    out[i * 2 + 1] = H[in[i] & 0xf];
  }
  out[len * 2] = '\0';
}

}  // namespace

struct bvm_meter_ledger {
  mutable std::mutex mu;
  uint8_t signer_sk[64]{};
  uint8_t signer_pk[32]{};
  std::unordered_map<std::string, TenantTotals> by_tenant;
};

extern "C" {

BVM_API bvm_meter_ledger_t* bvm_meter_create(const uint8_t signer_sk[64]) {
  if (signer_sk == nullptr) return nullptr;
  auto* l = new bvm_meter_ledger();
  std::memcpy(l->signer_sk, signer_sk, 64);
  std::memcpy(l->signer_pk, signer_sk + 32, 32);
  return l;
}

BVM_API void bvm_meter_destroy(bvm_meter_ledger_t* ledger) {
  if (ledger == nullptr) return;
  bvm_secure_zero(ledger->signer_sk, sizeof(ledger->signer_sk));
  delete ledger;
}

BVM_API int32_t bvm_meter_record(bvm_meter_ledger_t* ledger, const bvm_meter_record_t* rec) {
  if (ledger == nullptr || rec == nullptr) return BVM_ERR_INVALID_ARG;
  if (rec->tenant_id[0] == '\0') return BVM_ERR_INVALID_ARG;
  if (rec->tier != BVM_METER_TIER_CLOUD && rec->tier != BVM_METER_TIER_LOCAL) return BVM_ERR_INVALID_ARG;
  bvm_decimal_t zero{};
  if (bvm_dec_cmp(&rec->actual_cost, &zero) < 0 || bvm_dec_cmp(&rec->cloud_equiv, &zero) < 0) {
    return BVM_ERR_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lk(ledger->mu);
  std::string key(rec->tenant_id);
  auto it = ledger->by_tenant.find(key);
  if (it == ledger->by_tenant.end()) {
    if (ledger->by_tenant.size() >= BVM_METER_MAX_TENANTS) return BVM_ERR_QUEUE_FULL;
    it = ledger->by_tenant.emplace(key, TenantTotals{}).first;
  }
  TenantTotals& t = it->second;
  bvm_decimal_t next_cost{}, next_equiv{};
  if (bvm_dec_add(&t.total_cost, &rec->actual_cost, &next_cost) != BVM_OK ||
      bvm_dec_add(&t.total_cloud_equiv, &rec->cloud_equiv, &next_equiv) != BVM_OK) {
    return BVM_ERR_INVALID_ARG;
  }
  t.total_cost = next_cost;
  t.total_cloud_equiv = next_equiv;
  t.record_count += 1;
  t.in_tok += rec->input_tokens;
  t.out_tok += rec->output_tokens;
  if (rec->tier == BVM_METER_TIER_CLOUD) t.cloud_calls += 1;
  else t.local_calls += 1;
  if (t.start_s == 0 || rec->ts_unix_s < t.start_s) t.start_s = rec->ts_unix_s;
  if (rec->ts_unix_s > t.end_s) t.end_s = rec->ts_unix_s;
  return BVM_OK;
}

BVM_API int32_t bvm_meter_export_statement(const bvm_meter_ledger_t* ledger,
                                           const char* tenant_id,
                                           bvm_meter_statement_t* out_stmt) {
  if (ledger == nullptr || tenant_id == nullptr || out_stmt == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(out_stmt, 0, sizeof(*out_stmt));
  TenantTotals agg{};
  bool ok = true;
  {
    std::lock_guard<std::mutex> lk(ledger->mu);
    if (std::strcmp(tenant_id, "*") == 0) {
      for (const auto& kv : ledger->by_tenant) merge_totals(agg, kv.second, ok);
    } else {
      auto it = ledger->by_tenant.find(std::string(tenant_id));
      if (it != ledger->by_tenant.end()) agg = it->second;
    }
    if (!ok) return BVM_ERR_INVALID_ARG;
    bvm_decimal_t savings{};
    if (bvm_dec_sub(&agg.total_cloud_equiv, &agg.total_cost, &savings) != BVM_OK) {
      return BVM_ERR_INVALID_ARG;
    }
    copy_cstr(out_stmt->tenant_id, sizeof(out_stmt->tenant_id), tenant_id);
    out_stmt->record_count = agg.record_count;
    out_stmt->total_input_tokens = agg.in_tok;
    out_stmt->total_output_tokens = agg.out_tok;
    out_stmt->cloud_calls = agg.cloud_calls;
    out_stmt->local_calls = agg.local_calls;
    out_stmt->total_cost = agg.total_cost;
    out_stmt->total_cloud_equiv = agg.total_cloud_equiv;
    out_stmt->total_savings = savings;
    out_stmt->period_start_s = agg.start_s;
    out_stmt->period_end_s = agg.end_s;
    compute_stmt_digest(out_stmt, out_stmt->digest);
    bvm_ed25519_sign(out_stmt->digest, 32, ledger->signer_sk, out_stmt->sig);
  }
  return BVM_OK;
}

BVM_API int32_t bvm_meter_verify_statement(const bvm_meter_statement_t* stmt,
                                           const uint8_t signer_pk[32]) {
  if (stmt == nullptr || signer_pk == nullptr) return BVM_ERR_INVALID_ARG;
  uint8_t expected[32]{};
  compute_stmt_digest(stmt, expected);
  if (!bvm_ct_equal(expected, stmt->digest, 32)) return BVM_ERR_TAMPERED;
  return bvm_ed25519_verify(stmt->digest, 32, signer_pk, stmt->sig) == BVM_OK
      ? BVM_OK : BVM_ERR_TAMPERED;
}

BVM_API int32_t bvm_meter_format_json(const bvm_meter_statement_t* stmt,
                                      char* out_buf, size_t out_cap, size_t* out_len) {
  if (stmt == nullptr || out_buf == nullptr || out_cap < 256) return BVM_ERR_INVALID_ARG;
  char cost_s[64]{}, equiv_s[64]{}, save_s[64]{}, sig_hex[130]{};
  size_t l1 = 0, l2 = 0, l3 = 0;
  if (bvm_dec_format(&stmt->total_cost, cost_s, sizeof(cost_s), &l1) != BVM_OK ||
      bvm_dec_format(&stmt->total_cloud_equiv, equiv_s, sizeof(equiv_s), &l2) != BVM_OK ||
      bvm_dec_format(&stmt->total_savings, save_s, sizeof(save_s), &l3) != BVM_OK) {
    return BVM_ERR_INVALID_ARG;
  }
  hex_encode_bytes(stmt->sig, 64, sig_hex);
  const int n = std::snprintf(
      out_buf, out_cap,
      "{\"tenant\":\"%s\",\"records\":%llu,\"input_tokens\":%llu,\"output_tokens\":%llu,"
      "\"cloud_calls\":%llu,\"local_calls\":%llu,\"total_cost_usd\":\"%s\","
      "\"cloud_equiv_usd\":\"%s\",\"roi_savings_usd\":\"%s\",\"sig_ed25519\":\"%s\"}",
      stmt->tenant_id,
      static_cast<unsigned long long>(stmt->record_count),
      static_cast<unsigned long long>(stmt->total_input_tokens),
      static_cast<unsigned long long>(stmt->total_output_tokens),
      static_cast<unsigned long long>(stmt->cloud_calls),
      static_cast<unsigned long long>(stmt->local_calls),
      cost_s, equiv_s, save_s, sig_hex);
  if (n < 0 || static_cast<size_t>(n) >= out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  if (out_len != nullptr) *out_len = static_cast<size_t>(n);
  return BVM_OK;
}

}  // extern "C"
