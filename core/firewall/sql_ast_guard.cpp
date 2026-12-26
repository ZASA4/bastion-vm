#include "bvm_ast_guard.h"

#include <cctype>
#include <cstring>
#include <string>
#include <vector>

namespace {

enum TokKind { TK_IDENT, TK_STR, TK_NUM, TK_SEMI, TK_EQ, TK_OTHER };

struct Tok {
  TokKind kind;
  std::string text;  // uppercased for TK_IDENT
};

inline bool is_id_start(unsigned char c) { return std::isalpha(c) || c == '_' || c == '$' || c == '@'; }
inline bool is_id_char(unsigned char c) { return std::isalnum(c) || c == '_' || c == '$' || c == '@'; }

bool is_complete_sql_kw(const std::string& w) {
  return w == "SELECT" || w == "FROM" || w == "WHERE" || w == "UNION" || w == "ALL" ||
         w == "AND" || w == "OR" || w == "DROP" || w == "ALTER" || w == "TRUNCATE" ||
         w == "TABLE" || w == "INTO" || w == "OUTFILE" || w == "DUMPFILE" ||
         w == "GRANT" || w == "REVOKE" || w == "CREATE" || w == "EXEC" || w == "EXECUTE";
}

// Lex SQL while stripping --, #, and /* ... */ comments and splicing split identifiers
// (e.g. DR/**/OP -> DROP when adjacent with comment).
std::vector<Tok> lex_sql(const char* s, size_t n) {
  std::vector<Tok> out;
  size_t i = 0;
  bool after_comment = false;
  while (i < n) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      after_comment = false;
      ++i;
      continue;
    }
    if (c == '-' && i + 1 < n && s[i + 1] == '-') {
      i += 2;
      while (i < n && s[i] != '\n') ++i;
      after_comment = true;
      continue;
    }
    if (c == '#') {
      ++i;
      while (i < n && s[i] != '\n') ++i;
      after_comment = true;
      continue;
    }
    if (c == '/' && i + 1 < n && s[i + 1] == '*') {
      i += 2;
      while (i + 1 < n && !(s[i] == '*' && s[i + 1] == '/')) ++i;
      if (i + 1 < n) i += 2;
      after_comment = true;
      continue;
    }
    if (c == '\'' || c == '"' || c == '`') {
      const char q = s[i++];
      std::string lit;
      while (i < n) {
        if (s[i] == '\\' && i + 1 < n) { lit.push_back(s[i + 1]); i += 2; continue; }
        if (s[i] == q) {
          if (i + 1 < n && s[i + 1] == q) { lit.push_back(q); i += 2; continue; }
          ++i;
          break;
        }
        lit.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(s[i++]))));
      }
      if (q == '"' || q == '`') {
        if (after_comment && !out.empty() && out.back().kind == TK_IDENT) out.back().text += lit;
        else out.push_back({TK_IDENT, lit});
      } else {
        out.push_back({TK_STR, lit});
      }
      after_comment = false;
      continue;
    }
    if (is_id_start(c)) {
      std::string id;
      while (i < n && is_id_char(static_cast<unsigned char>(s[i]))) {
        id.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(s[i++]))));
      }
      if (after_comment && !out.empty() && out.back().kind == TK_IDENT &&
          !is_complete_sql_kw(out.back().text) && !is_complete_sql_kw(id)) {
        // Inline comment splice attack: DR/**/OP -> DROP (don't merge UNION/**/SELECT)
        out.back().text += id;
      } else {
        out.push_back({TK_IDENT, id});
      }
      after_comment = false;
      continue;
    }
    if (std::isdigit(c)) {
      std::string num;
      while (i < n && (std::isdigit(static_cast<unsigned char>(s[i])) || s[i] == '.')) num.push_back(s[i++]);
      out.push_back({TK_NUM, num});
      after_comment = false;
      continue;
    }
    if (c == ';') out.push_back({TK_SEMI, ";"});
    else if (c == '=') out.push_back({TK_EQ, "="});
    else out.push_back({TK_OTHER, std::string(1, static_cast<char>(c))});
    after_comment = false;
    ++i;
  }
  return out;
}

bool is_ddl_dcl(const std::string& kw) {
  return kw == "DROP" || kw == "ALTER" || kw == "TRUNCATE" || kw == "GRANT" ||
         kw == "REVOKE" || kw == "CREATE" || kw == "SHUTDOWN";
}

bool is_exec_kw(const std::string& kw) {
  return kw == "XP_CMDSHELL" || kw == "EXEC" || kw == "EXECUTE" || kw == "PG_SLEEP" || kw == "SLEEP";
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_sql_ast_check(const char* sql, size_t len, bvm_ast_result_t* out) {
  if (!out || (len > 0 && !sql)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  if (len == 0) return BVM_OK;

  const auto toks = lex_sql(sql, len);
  out->token_count = static_cast<uint32_t>(toks.size());
  uint32_t flags = 0;
  uint32_t stmts = toks.empty() ? 0u : 1u;

  bool in_where = false;
  for (size_t i = 0; i < toks.size(); ++i) {
    const auto& t = toks[i];
    if (t.kind == TK_SEMI) {
      // Check if any non-trivial token follows the semicolon (stacked query)
      if (i + 1 < toks.size()) {
        flags |= BVM_AST_SQL_STACKED;
        ++stmts;
      }
      in_where = false;
      continue;
    }
    if (t.kind == TK_IDENT) {
      if (t.text == "WHERE") in_where = true;
      if (is_ddl_dcl(t.text)) flags |= BVM_AST_SQL_DDL_DCL;
      if (is_exec_kw(t.text)) flags |= BVM_AST_SQL_EXEC;
      if (t.text == "UNION") {
        size_t j = i + 1;
        if (j < toks.size() && toks[j].kind == TK_IDENT && (toks[j].text == "ALL" || toks[j].text == "DISTINCT")) ++j;
        if (j < toks.size() && toks[j].kind == TK_IDENT && toks[j].text == "SELECT") flags |= BVM_AST_SQL_UNION;
      }
      if (t.text == "INTO" && i + 1 < toks.size() && toks[i + 1].kind == TK_IDENT &&
          (toks[i + 1].text == "OUTFILE" || toks[i + 1].text == "DUMPFILE")) {
        flags |= BVM_AST_SQL_FILE_OP;
      }
      if (t.text == "LOAD_FILE" || t.text == "COPY") flags |= BVM_AST_SQL_FILE_OP;
      // Boolean tautology: OR <x> = <x> or WHERE <x> = <x>
      if (t.text == "OR" && i + 3 < toks.size() && toks[i + 2].kind == TK_EQ) {
        if ((toks[i + 1].kind == TK_NUM || toks[i + 1].kind == TK_STR) &&
            toks[i + 1].kind == toks[i + 3].kind && toks[i + 1].text == toks[i + 3].text) {
          flags |= BVM_AST_SQL_TAUTOLOGY;
        }
      }
      if (t.text == "OR" && i + 1 < toks.size() && toks[i + 1].kind == TK_IDENT && toks[i + 1].text == "TRUE") {
        flags |= BVM_AST_SQL_TAUTOLOGY;
      }
    }
    if (in_where && t.kind == TK_EQ && i >= 1 && i + 1 < toks.size()) {
      if ((toks[i - 1].kind == TK_NUM || toks[i - 1].kind == TK_STR) &&
          toks[i - 1].kind == toks[i + 1].kind && toks[i - 1].text == toks[i + 1].text) {
        flags |= BVM_AST_SQL_TAUTOLOGY;
      }
    }
  }
  out->stmt_count = stmts;
  out->flags = flags;
  out->blocked = (flags != 0u) ? 1u : 0u;
  const char* reason = "safe";
  if (flags & BVM_AST_SQL_DDL_DCL) reason = "sql_ddl_dcl";
  else if (flags & BVM_AST_SQL_STACKED) reason = "sql_stacked_query";
  else if (flags & BVM_AST_SQL_UNION) reason = "sql_union_select";
  else if (flags & BVM_AST_SQL_FILE_OP) reason = "sql_file_op";
  else if (flags & BVM_AST_SQL_TAUTOLOGY) reason = "sql_tautology";
  else if (flags & BVM_AST_SQL_EXEC) reason = "sql_exec_call";
  std::strncpy(out->reason, reason, sizeof(out->reason) - 1u);
  return BVM_OK;
}

}  // extern "C"
