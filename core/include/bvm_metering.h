#ifndef BVM_METERING_H
#define BVM_METERING_H

#include "bvm_abi.h"
#include "bvm_decimal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_METER_TIER_CLOUD  1u
#define BVM_METER_TIER_LOCAL  2u
#define BVM_METER_MAX_TENANTS 64u

typedef struct bvm_meter_record_s {
  char tenant_id[64];
  uint32_t tier;              /* BVM_METER_TIER_CLOUD or BVM_METER_TIER_LOCAL */
  uint64_t input_tokens;
  uint64_t output_tokens;
  bvm_decimal_t actual_cost;  /* micro-USD exact 128-bit fixed-point */
  bvm_decimal_t cloud_equiv;  /* baseline cloud cost for ROI savings */
  uint64_t ts_unix_s;
} bvm_meter_record_t;

typedef struct bvm_meter_statement_s {
  char tenant_id[64];
  uint64_t record_count;
  uint64_t total_input_tokens;
  uint64_t total_output_tokens;
  uint64_t cloud_calls;
  uint64_t local_calls;
  bvm_decimal_t total_cost;
  bvm_decimal_t total_cloud_equiv;
  bvm_decimal_t total_savings;
  uint64_t period_start_s;
  uint64_t period_end_s;
  uint8_t digest[32];
  uint8_t sig[64];
} bvm_meter_statement_t;

typedef struct bvm_meter_ledger bvm_meter_ledger_t;

BVM_API bvm_meter_ledger_t* bvm_meter_create(const uint8_t signer_sk[64]);
BVM_API void bvm_meter_destroy(bvm_meter_ledger_t* ledger);

/* Record a usage event using exact 128-bit fixed-point micro-USD arithmetic. */
BVM_API int32_t bvm_meter_record(bvm_meter_ledger_t* ledger, const bvm_meter_record_t* rec);

/* Export an Ed25519-signed Billing & Hybrid-ROI statement for a tenant (or "*" for all). */
BVM_API int32_t bvm_meter_export_statement(const bvm_meter_ledger_t* ledger,
                                           const char* tenant_id,
                                           bvm_meter_statement_t* out_stmt);

/* Offline-verify an exported Billing & Hybrid-ROI statement against the signer pubkey. */
BVM_API int32_t bvm_meter_verify_statement(const bvm_meter_statement_t* stmt,
                                           const uint8_t signer_pk[32]);

/* Format canonical JSON billing report from a verified statement. */
BVM_API int32_t bvm_meter_format_json(const bvm_meter_statement_t* stmt,
                                      char* out_buf, size_t out_cap, size_t* out_len);

#ifdef __cplusplus
}
#endif

#endif /* BVM_METERING_H */
