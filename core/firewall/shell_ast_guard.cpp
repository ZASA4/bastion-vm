#include "bvm_ast_guard.h"

#include <cctype>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct ShTok {
  std::string word;
  bool is_op = false;
  bool had_quote_escape = false;
};

std::string basename_lower(const std::string& w) {
  const size_t sl = w.rfind('/');
  std::string b = (sl == std::string::npos) ? w : w.substr(sl + 1);
  for (char& c : b) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return b;
}

bool is_interp(const std::string& b) {
  return b == "sh" || b == "bash" || b == "zsh" || b == "dash" || b == "ksh" ||
         b == "python" || b == "python3" || b == "perl" || b == "ruby" || b == "node";
}

bool is_dangerous_bin(const std::string& b) {
  return b == "curl" || b == "wget" || b == "nc" || b == "ncat" || b == "netcat" ||
         b == "socat" || b == "scp" || b == "ssh" || b == "eval";
}

std::vector<ShTok> lex_shell(const char* s, size_t n, uint32_t& flags) {
  std::vector<ShTok> out;
  size_t i = 0;
  while (i < n) {
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
    if (i >= n) break;
    if (s[i] == '|' || s[i] == ';' || s[i] == '&' || s[i] == '>' || s[i] == '<') {
      if ((s[i] == '<' || s[i] == '>') && i + 1 < n && s[i + 1] == '(') {
        flags |= BVM_AST_SH_PROC_SUBST;
        i += 2;
        continue;
      }
      std::string op(1, s[i++]);
      if (i < n && s[i] == op[0]) op.push_back(s[i++]);
      out.push_back({op, true, false});
      continue;
    }
    ShTok tk;
    while (i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' &&
           s[i] != '|' && s[i] != ';' && s[i] != '&' && s[i] != '>' && s[i] != '<') {
      if (s[i] == '\'' || s[i] == '"') {
        const char q = s[i++];
        tk.had_quote_escape = true;
        while (i < n && s[i] != q) {
          if (q == '"' && s[i] == '$' && i + 1 < n && s[i + 1] == '(') flags |= BVM_AST_SH_CMD_SUBST;
          if (q == '"' && s[i] == '`') flags |= BVM_AST_SH_CMD_SUBST;
          if (q == '"' && s[i] == '\\' && i + 1 < n) { tk.word.push_back(s[i + 1]); i += 2; continue; }
          tk.word.push_back(s[i++]);
        }
        if (i < n) ++i;
        else flags |= BVM_AST_SH_OBFUSCATED;  // unclosed quote evasion
      } else if (s[i] == '\\' && i + 1 < n) {
        tk.had_quote_escape = true;
        tk.word.push_back(s[i + 1]);
        i += 2;
      } else if (s[i] == '$' && i + 1 < n && s[i + 1] == '(') {
        flags |= BVM_AST_SH_CMD_SUBST;
        tk.word += "$(";
        i += 2;
      } else if (s[i] == '`') {
        flags |= BVM_AST_SH_CMD_SUBST;
        tk.word.push_back(s[i++]);
      } else {
        tk.word.push_back(s[i++]);
      }
    }
    if (!tk.word.empty()) out.push_back(std::move(tk));
  }
  return out;
}

bool is_sensitive_path(const std::string& p, const char* ws_prefix) {
  if (p.empty()) return false;
  if (p.find("/etc/") == 0 || p.find("/root/") == 0 || p.find("/proc/") == 0 ||
      p.find("/dev/tcp/") == 0 || p.find(".ssh/") != std::string::npos ||
      p.find("..") != std::string::npos) {
    return true;
  }
  if (ws_prefix && ws_prefix[0] != '\0' && p[0] == '/') {
    const size_t wl = std::strlen(ws_prefix);
    if (p.size() < wl || std::memcmp(p.data(), ws_prefix, wl) != 0) return true;
  }
  return false;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_shell_ast_check(const char* cmd, size_t len,
                                    const char* workspace_prefix,
                                    bvm_ast_result_t* out) {
  if (!out || (len > 0 && !cmd)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  if (len == 0) return BVM_OK;

  uint32_t flags = 0;
  const auto toks = lex_shell(cmd, len, flags);
  out->token_count = static_cast<uint32_t>(toks.size());
  uint32_t stmts = toks.empty() ? 0u : 1u;
  bool at_cmd_start = true;
  bool after_pipe = false;
  bool after_redir = false;
  bool saw_base64 = false;

  for (size_t i = 0; i < toks.size(); ++i) {
    const auto& t = toks[i];
    if (t.is_op) {
      if (t.word == "|" || t.word == "||") { after_pipe = (t.word == "|"); at_cmd_start = true; ++stmts; }
      else if (t.word == ";" || t.word == "&&" || t.word == "&") { at_cmd_start = true; after_pipe = false; ++stmts; }
      else if (t.word == ">" || t.word == ">>") { after_redir = true; }
      continue;
    }
    if (after_redir) {
      if (is_sensitive_path(t.word, workspace_prefix)) flags |= BVM_AST_SH_BAD_REDIRECT;
      after_redir = false;
      continue;
    }
    const std::string bin = basename_lower(t.word);
    if (bin == "base64") saw_base64 = true;
    if (at_cmd_start) {
      if (is_dangerous_bin(bin)) {
        flags |= BVM_AST_SH_DANGEROUS_BIN;
        if (t.had_quote_escape) flags |= BVM_AST_SH_OBFUSCATED;
      }
      if (after_pipe && is_interp(bin)) {
        flags |= BVM_AST_SH_PIPE_INTERP;
        if (t.had_quote_escape) flags |= BVM_AST_SH_OBFUSCATED;
      }
      if (saw_base64 && after_pipe && is_interp(bin)) flags |= BVM_AST_SH_PIPE_INTERP;
      if (t.had_quote_escape && (bin == "rm" || bin == "chmod" || bin == "cat")) {
        if (t.word.find('/') == std::string::npos) flags |= BVM_AST_SH_OBFUSCATED;
      }
      at_cmd_start = false;
      after_pipe = false;
    } else if (is_sensitive_path(t.word, nullptr) &&
               (t.word.find(".ssh/") != std::string::npos || t.word.find("/etc/shadow") == 0)) {
      flags |= BVM_AST_SH_BAD_REDIRECT;
    }
  }
  out->stmt_count = stmts;
  out->flags = flags;
  out->blocked = (flags != 0u) ? 1u : 0u;
  const char* reason = "safe";
  if (flags & BVM_AST_SH_PIPE_INTERP) reason = "shell_pipe_interp";
  else if (flags & BVM_AST_SH_CMD_SUBST) reason = "shell_cmd_subst";
  else if (flags & BVM_AST_SH_PROC_SUBST) reason = "shell_proc_subst";
  else if (flags & BVM_AST_SH_BAD_REDIRECT) reason = "shell_bad_redirect";
  else if (flags & BVM_AST_SH_DANGEROUS_BIN) reason = "shell_dangerous_bin";
  else if (flags & BVM_AST_SH_OBFUSCATED) reason = "shell_obfuscated";
  std::strncpy(out->reason, reason, sizeof(out->reason) - 1u);
  return BVM_OK;
}

}  // extern "C"
