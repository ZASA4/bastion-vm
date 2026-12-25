#ifndef BVM_JSON_MINI_HPP
#define BVM_JSON_MINI_HPP

#include "bvm_schema.h"

#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace bvm_json {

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
    ++p; out.clear();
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
          out.push_back('?'); p += 4;
        } else return false;
      } else out.push_back(c);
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
    out.type = BVM_JTYPE_NUMBER; out.nval = d; out.is_int = !has_frac && std::floor(d) == d;
    return true;
  }

  bool parse_val(JVal& out, int depth) {
    if (depth > kMaxDepth) return false;
    ws();
    if (p >= n) return false;
    const char c = s[p];
    if (c == 'n' && p + 4 <= n && std::memcmp(s + p, "null", 4) == 0) { out.type = BVM_JTYPE_NULL; p += 4; return true; }
    if (c == 't' && p + 4 <= n && std::memcmp(s + p, "true", 4) == 0) { out.type = BVM_JTYPE_BOOL; out.bval = true; p += 4; return true; }
    if (c == 'f' && p + 5 <= n && std::memcmp(s + p, "false", 5) == 0) { out.type = BVM_JTYPE_BOOL; out.bval = false; p += 5; return true; }
    if (c == '"') { out.type = BVM_JTYPE_STRING; return parse_str(out.sval); }
    if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return parse_num(out);
    if (c == '[') {
      ++p; out.type = BVM_JTYPE_ARRAY; ws();
      if (p < n && s[p] == ']') { ++p; return true; }
      for (;;) {
        JVal elem;
        if (!parse_val(elem, depth + 1)) return false;
        out.arr.push_back(std::move(elem)); ws();
        if (p < n && s[p] == ',') { ++p; continue; }
        if (p < n && s[p] == ']') { ++p; return true; }
        return false;
      }
    }
    if (c == '{') {
      ++p; out.type = BVM_JTYPE_OBJECT; ws();
      if (p < n && s[p] == '}') { ++p; return true; }
      for (;;) {
        ws(); std::string key;
        if (!parse_str(key)) return false;
        ws();
        if (p >= n || s[p] != ':') return false;
        ++p; JVal val;
        if (!parse_val(val, depth + 1)) return false;
        if (out.obj.count(key) > 0) return false;
        out.obj.emplace(std::move(key), std::move(val)); ws();
        if (p < n && s[p] == ',') { ++p; continue; }
        if (p < n && s[p] == '}') { ++p; return true; }
        return false;
      }
    }
    return false;
  }
};

}  // namespace bvm_json

#endif  // BVM_JSON_MINI_HPP
