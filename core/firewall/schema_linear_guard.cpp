#include "bvm_schema.h"

#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace {

constexpr int kMaxDepth = 32;

struct JVal {
  uint8_t type = BVM_JTYPE_NULL;
  bool bval = false;
  bool is_int = false;
  double nval = 0.0;
  std::string sval;
  std::vector<JVal> arr;
  std::map<std::string, JVal> obj;
};

struct Parser {
  const char* s;
  size_t n;
  size_t p = 0;

  void ws() {
    while (p < n && (s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r')) ++p;
  }

  bool parse_str(std::string& out) {
    if (p >= n || s[p] != '"') return false;
    ++p;
    out.clear();
    while (p < n) {
      const char c = s[p++];
      if (c == '"') return true;
      if (static_cast<unsigned char>(c) < 0x20u) return false;
      if (c == '\\') {
        if (p >= n) return false;
        const char e = s[p++];
        if (e == '"' || e == '\\' || e == '/') out.push_back(e);
        else if (e == 'b') out.push_back('\b');
        else if (e == 'f') out.push_back('\f');
        else if (e == 'n') out.push_back('\n');
        else if (e == 'r') out.push_back('\r');
        else if (e == 't') out.push_back('\t');
        else if (e == 'u' && p + 4 <= n) {
          for (int i = 0; i < 4; ++i) {
            if (!std::isxdigit(static_cast<unsigned char>(s[p + i]))) return false;
          }
          out.push_back('?');
          p += 4;
        } else return false;
      } else {
        out.push_back(c);
      }
    }
    return false;
  }

  bool parse_num(JVal& out) {
    const size_t start = p;
    if (p < n && s[p] == '-') ++p;
    if (p >= n || !std::isdigit(static_cast<unsigned char>(s[p]))) return false;
    if (s[p] == '0') ++p;
    else while (p < n && std::isdigit(static_cast<unsigned char>(s[p]))) ++p;
    bool has_frac = false;
    if (p < n && s[p] == '.') {
      has_frac = true; ++p;
      if (p >= n || !std::isdigit(static_cast<unsigned char>(s[p]))) return false;
      while (p < n && std::isdigit(static_cast<unsigned char>(s[p]))) ++p;
    }
    if (p < n && (s[p] == 'e' || s[p] == 'E')) {
      has_frac = true; ++p;
      if (p < n && (s[p] == '+' || s[p] == '-')) ++p;
      if (p >= n || !std::isdigit(static_cast<unsigned char>(s[p]))) return false;
      while (p < n && std::isdigit(static_cast<unsigned char>(s[p]))) ++p;
    }
    const std::string tok(s + start, p - start);
    char* end = nullptr;
    const double d = std::strtod(tok.c_str(), &end);
    if (end != tok.c_str() + tok.size() || !std::isfinite(d)) return false;
    out.type = BVM_JTYPE_NUMBER;
    out.nval = d;
    out.is_int = !has_frac && std::floor(d) == d;
    return true;
  }

  bool parse_val(JVal& out, int depth) {
    if (depth > kMaxDepth) return false;
    ws();
    if (p >= n) return false;
    const char c = s[p];
    if (c == 'n' && p + 4 <= n && std::memcmp(s + p, "null", 4) == 0) {
      out.type = BVM_JTYPE_NULL; p += 4; return true;
    }
    if (c == 't' && p + 4 <= n && std::memcmp(s + p, "true", 4) == 0) {
      out.type = BVM_JTYPE_BOOL; out.bval = true; p += 4; return true;
    }
    if (c == 'f' && p + 5 <= n && std::memcmp(s + p, "false", 5) == 0) {
      out.type = BVM_JTYPE_BOOL; out.bval = false; p += 5; return true;
    }
    if (c == '"') { out.type = BVM_JTYPE_STRING; return parse_str(out.sval); }
    if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return parse_num(out);
    if (c == '[') {
      ++p; out.type = BVM_JTYPE_ARRAY; ws();
      if (p < n && s[p] == ']') { ++p; return true; }
      for (;;) {
        JVal elem;
        if (!parse_val(elem, depth + 1)) return false;
        out.arr.push_back(std::move(elem));
        ws();
        if (p < n && s[p] == ',') { ++p; continue; }
        if (p < n && s[p] == ']') { ++p; return true; }
        return false;
      }
    }
    if (c == '{') {
      ++p; out.type = BVM_JTYPE_OBJECT; ws();
      if (p < n && s[p] == '}') { ++p; return true; }
      for (;;) {
        ws();
        std::string key;
        if (!parse_str(key)) return false;
        ws();
        if (p >= n || s[p] != ':') return false;
        ++p;
        JVal val;
        if (!parse_val(val, depth + 1)) return false;
        if (out.obj.count(key) > 0) return false;  // reject duplicate keys
        out.obj.emplace(std::move(key), std::move(val));
        ws();
        if (p < n && s[p] == ',') { ++p; continue; }
        if (p < n && s[p] == '}') { ++p; return true; }
        return false;
      }
    }
    return false;
  }
};

void set_err(char* out, size_t cap, const char* msg) {
  if (out == nullptr || cap == 0) return;
  std::snprintf(out, cap, "%s", msg);
}

bool match_type(const JVal& v, uint8_t expected) {
  if (expected == BVM_JTYPE_ANY) return true;
  if (expected == BVM_JTYPE_INTEGER) return v.type == BVM_JTYPE_NUMBER && v.is_int;
  if (expected == BVM_JTYPE_NUMBER) return v.type == BVM_JTYPE_NUMBER;
  return v.type == expected;
}

bool in_enum_csv(const std::string& val, const char* csv) {
  if (csv == nullptr || csv[0] == '\0') return true;
  const char* p = csv;
  while (*p != '\0') {
    const char* comma = std::strchr(p, ',');
    const size_t len = comma ? static_cast<size_t>(comma - p) : std::strlen(p);
    if (val.size() == len && std::memcmp(val.data(), p, len) == 0) return true;
    if (!comma) break;
    p = comma + 1;
  }
  return false;
}

const JVal* lookup_path(const JVal& root, const char* path) {
  const JVal* cur = &root;
  const char* p = path;
  while (*p != '\0') {
    if (cur->type != BVM_JTYPE_OBJECT) return nullptr;
    const char* dot = std::strchr(p, '.');
    const std::string seg = dot ? std::string(p, static_cast<size_t>(dot - p)) : std::string(p);
    auto it = cur->obj.find(seg);
    if (it == cur->obj.end()) return nullptr;
    cur = &it->second;
    if (!dot) break;
    p = dot + 1;
  }
  return cur;
}

}  // namespace

extern "C" {

BVM_API void bvm_schema_init(bvm_schema_t* s, int additional_properties_allowed) {
  if (s == nullptr) return;
  std::memset(s, 0, sizeof(*s));
  s->additional_properties_allowed = additional_properties_allowed ? 1u : 0u;
}

BVM_API int32_t bvm_schema_add_prop(bvm_schema_t* s, const bvm_schema_prop_t* prop) {
  if (s == nullptr || prop == nullptr || prop->name[0] == '\0') return BVM_ERR_INVALID_ARG;
  if (s->prop_count >= BVM_SCHEMA_MAX_PROPS) return BVM_ERR_BUFFER_TOO_SMALL;
  s->props[s->prop_count++] = *prop;
  return BVM_OK;
}

BVM_API int32_t bvm_schema_add_linear(bvm_schema_t* s, const bvm_linear_constraint_t* constraint) {
  if (s == nullptr || constraint == nullptr || constraint->term_count == 0 ||
      constraint->term_count > BVM_SCHEMA_MAX_TERMS || !std::isfinite(constraint->max_value)) {
    return BVM_ERR_INVALID_ARG;
  }
  if (s->constraint_count >= BVM_SCHEMA_MAX_CONSTRAINTS) return BVM_ERR_BUFFER_TOO_SMALL;
  s->constraints[s->constraint_count++] = *constraint;
  return BVM_OK;
}

BVM_API int32_t bvm_schema_validate(const bvm_schema_t* s, const char* json, size_t json_len,
                                    char* out_err, size_t err_cap) {
  if (s == nullptr || (json_len > 0 && json == nullptr)) return BVM_ERR_INVALID_ARG;
  if (out_err != nullptr && err_cap > 0) out_err[0] = '\0';
  Parser parser{json, json_len, 0};
  JVal root;
  if (!parser.parse_val(root, 0)) { set_err(out_err, err_cap, "invalid_json"); return BVM_ERR_SCHEMA; }
  parser.ws();
  if (parser.p != parser.n || root.type != BVM_JTYPE_OBJECT) {
    set_err(out_err, err_cap, "root_not_object"); return BVM_ERR_SCHEMA;
  }
  if (!s->additional_properties_allowed) {
    for (const auto& kv : root.obj) {
      bool known = false;
      for (uint8_t i = 0; i < s->prop_count; ++i) {
        const char* dot = std::strchr(s->props[i].name, '.');
        const std::string top = dot ? std::string(s->props[i].name, static_cast<size_t>(dot - s->props[i].name))
                                    : std::string(s->props[i].name);
        if (kv.first == top) { known = true; break; }
      }
      if (!known) { set_err(out_err, err_cap, "additional_property_forbidden"); return BVM_ERR_SCHEMA; }
    }
  }
  for (uint8_t i = 0; i < s->prop_count; ++i) {
    const auto& pr = s->props[i];
    const JVal* v = lookup_path(root, pr.name);
    if (v == nullptr) {
      if (pr.required) { set_err(out_err, err_cap, "missing_required"); return BVM_ERR_SCHEMA; }
      continue;
    }
    if (!match_type(*v, pr.type)) { set_err(out_err, err_cap, "type_mismatch"); return BVM_ERR_SCHEMA; }
    if (v->type == BVM_JTYPE_NUMBER) {
      if (pr.has_min && v->nval < pr.min_val) { set_err(out_err, err_cap, "below_minimum"); return BVM_ERR_SCHEMA; }
      if (pr.has_max && v->nval > pr.max_val) { set_err(out_err, err_cap, "above_maximum"); return BVM_ERR_SCHEMA; }
    } else if (v->type == BVM_JTYPE_STRING) {
      if (pr.has_min_len && v->sval.size() < pr.min_len) { set_err(out_err, err_cap, "string_too_short"); return BVM_ERR_SCHEMA; }
      if (pr.has_max_len && v->sval.size() > pr.max_len) { set_err(out_err, err_cap, "string_too_long"); return BVM_ERR_SCHEMA; }
      if (!in_enum_csv(v->sval, pr.enum_csv)) { set_err(out_err, err_cap, "enum_violation"); return BVM_ERR_SCHEMA; }
    } else if (v->type == BVM_JTYPE_ARRAY && pr.array_item_type != BVM_JTYPE_ANY) {
      for (const auto& el : v->arr) {
        if (!match_type(el, pr.array_item_type)) { set_err(out_err, err_cap, "array_item_type"); return BVM_ERR_SCHEMA; }
      }
    }
  }
  for (uint8_t c = 0; c < s->constraint_count; ++c) {
    const auto& lc = s->constraints[c];
    double acc = lc.is_product ? 1.0 : 0.0;
    for (uint8_t t = 0; t < lc.term_count; ++t) {
      const JVal* v = lookup_path(root, lc.terms[t].field);
      if (v == nullptr || v->type != BVM_JTYPE_NUMBER) { set_err(out_err, err_cap, "constraint_field_missing"); return BVM_ERR_SCHEMA; }
      if (lc.is_product) acc *= (lc.terms[t].coeff * v->nval);
      else acc += (lc.terms[t].coeff * v->nval);
      if (!std::isfinite(acc)) { set_err(out_err, err_cap, "constraint_overflow"); return BVM_ERR_SCHEMA; }
    }
    if (acc > lc.max_value) { set_err(out_err, err_cap, "linear_constraint_violated"); return BVM_ERR_SCHEMA; }
  }
  return BVM_OK;
}

}  // extern "C"
