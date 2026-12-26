#ifndef BVM_AST_GUARD_H
#define BVM_AST_GUARD_H

#include "bvm_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_AST_SAFE              0u
#define BVM_AST_SQL_STACKED       (1u << 0)
#define BVM_AST_SQL_DDL_DCL       (1u << 1)
#define BVM_AST_SQL_UNION         (1u << 2)
#define BVM_AST_SQL_FILE_OP       (1u << 3)
#define BVM_AST_SQL_TAUTOLOGY     (1u << 4)
#define BVM_AST_SQL_EXEC          (1u << 5)

#define BVM_AST_SH_CMD_SUBST      (1u << 8)
#define BVM_AST_SH_PROC_SUBST     (1u << 9)
#define BVM_AST_SH_PIPE_INTERP    (1u << 10)
#define BVM_AST_SH_BAD_REDIRECT   (1u << 11)
#define BVM_AST_SH_OBFUSCATED     (1u << 12)
#define BVM_AST_SH_DANGEROUS_BIN  (1u << 13)

typedef struct bvm_ast_result_s {
  uint8_t blocked;
  uint32_t flags;
  uint32_t token_count;
  uint32_t stmt_count;
  char reason[64];
} bvm_ast_result_t;

/* Lexer + recursive-descent SQL AST analyzer (comment-stripping, unquoting). */
BVM_API int32_t bvm_sql_ast_check(const char* sql, size_t len, bvm_ast_result_t* out);

/* POSIX shell lexer + AST analyzer (quote concat, escapes, substitutions, pipes). */
BVM_API int32_t bvm_shell_ast_check(const char* cmd, size_t len,
                                    const char* workspace_prefix,
                                    bvm_ast_result_t* out);

#ifdef __cplusplus
}
#endif

#endif /* BVM_AST_GUARD_H */
