#include "bvm_schema.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void check_s(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[schema]: %s\n", name); ++fails; }
}

bvm_schema_t make_transfer_schema() {
  bvm_schema_t s;
  bvm_schema_init(&s, 0);
  bvm_schema_prop_t p{};
  std::strncpy(p.name, "currency", 47); p.type = BVM_JTYPE_STRING; p.required = 1;
  std::strncpy(p.enum_csv, "USD,EUR,GBP", 127);
  bvm_schema_add_prop(&s, &p);

  p = {}; std::strncpy(p.name, "amount", 47); p.type = BVM_JTYPE_NUMBER; p.required = 1;
  p.has_min = 1; p.min_val = 0.0; p.has_max = 1; p.max_val = 10000.0;
  bvm_schema_add_prop(&s, &p);

  p = {}; std::strncpy(p.name, "fee", 47); p.type = BVM_JTYPE_NUMBER; p.required = 1;
  p.has_min = 1; p.min_val = 0.0; p.has_max = 1; p.max_val = 1000.0;
  bvm_schema_add_prop(&s, &p);

  p = {}; std::strncpy(p.name, "qty", 47); p.type = BVM_JTYPE_INTEGER; p.required = 1;
  p.has_min = 1; p.min_val = 1.0; p.has_max = 1; p.max_val = 100.0;
  bvm_schema_add_prop(&s, &p);

  p = {}; std::strncpy(p.name, "unit_price", 47); p.type = BVM_JTYPE_NUMBER; p.required = 1;
  p.has_min = 1; p.min_val = 0.0;
  bvm_schema_add_prop(&s, &p);

  p = {}; std::strncpy(p.name, "meta.note", 47); p.type = BVM_JTYPE_STRING; p.required = 0;
  p.has_min_len = 1; p.min_len = 1; p.has_max_len = 1; p.max_len = 32;
  bvm_schema_add_prop(&s, &p);

  // amount + fee <= 5000.0
  bvm_linear_constraint_t c1{};
  c1.term_count = 2; c1.is_product = 0; c1.max_value = 5000.0;
  std::strncpy(c1.terms[0].field, "amount", 31); c1.terms[0].coeff = 1.0;
  std::strncpy(c1.terms[1].field, "fee", 31); c1.terms[1].coeff = 1.0;
  bvm_schema_add_linear(&s, &c1);

  // qty * unit_price <= 2000.0
  bvm_linear_constraint_t c2{};
  c2.term_count = 2; c2.is_product = 1; c2.max_value = 2000.0;
  std::strncpy(c2.terms[0].field, "qty", 31); c2.terms[0].coeff = 1.0;
  std::strncpy(c2.terms[1].field, "unit_price", 31); c2.terms[1].coeff = 1.0;
  bvm_schema_add_linear(&s, &c2);
  return s;
}

}  // namespace

int run_schema_tests() {
  int fails = 0;
  const bvm_schema_t s = make_transfer_schema();
  char err[64]{};

  for (int i = 0; i < 1000; ++i) {
    const int mode = i % 10;
    std::string js;
    bool expect_ok = false;
    if (mode < 4) {
      const double amt = 100.0 + (i % 4000);
      const double fee = 10.0 + (i % 50);
      js = "{\"currency\":\"USD\",\"amount\":" + std::to_string(amt) +
           ",\"fee\":" + std::to_string(fee) + ",\"qty\":2,\"unit_price\":50.0,\"meta\":{\"note\":\"ok\"}}";
      expect_ok = true;
    } else if (mode == 4) {
      js = "{\"currency\":\"USD\",\"amount\":4950,\"fee\":100,\"qty\":1,\"unit_price\":10}";
    } else if (mode == 5) {
      js = "{\"currency\":\"USD\",\"amount\":10,\"fee\":1,\"qty\":10,\"unit_price\":300}";
    } else if (mode == 6) {
      js = "{\"currency\":\"BTC\",\"amount\":10,\"fee\":1,\"qty\":1,\"unit_price\":10}";
    } else if (mode == 7) {
      js = "{\"currency\":\"USD\",\"amount\":10,\"fee\":1,\"qty\":1.5,\"unit_price\":10}";
    } else if (mode == 8) {
      js = "{\"currency\":\"USD\",\"amount\":10,\"fee\":1,\"qty\":1,\"unit_price\":10,\"evil\":true}";
    } else {
      js = (i % 20 == 9)
          ? "{\"currency\":\"USD\",\"amount\":NaN,\"fee\":1,\"qty\":1,\"unit_price\":10}"
          : "{\"currency\":\"USD\",\"amount\":1e309,\"fee\":1,\"qty\":1,\"unit_price\":10}";
    }
    const int32_t st = bvm_schema_validate(&s, js.data(), js.size(), err, sizeof(err));
    if (expect_ok) check_s(st == BVM_OK, "valid json accepted", fails);
    else check_s(st == BVM_ERR_SCHEMA, "hostile json rejected", fails);
  }
  const std::string dup = "{\"currency\":\"USD\",\"currency\":\"EUR\",\"amount\":1,\"fee\":1,\"qty\":1,\"unit_price\":1}";
  check_s(bvm_schema_validate(&s, dup.data(), dup.size(), err, sizeof(err)) == BVM_ERR_SCHEMA,
          "duplicate key rejected", fails);
  return fails;
}
