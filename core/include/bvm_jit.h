#ifndef BVM_JIT_H
#define BVM_JIT_H

#include "bvm_abi.h"
#include "bvm_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bvm_jit_prog bvm_jit_prog_t;

/* Compile validated BastionVM bytecode to native ARM64 (MAP_JIT) or x86_64 (W^X)
 * machine code, with transparent interpreter fallback if PROT_EXEC is forbidden. */
BVM_API int32_t bvm_jit_compile(const bvm_program_t* prog, bvm_jit_prog_t** out_jit);

/* Execute compiled JIT policy (bit-exact with bvm_exec()). */
BVM_API int32_t bvm_jit_exec(const bvm_jit_prog_t* jit,
                             const bvm_request_ctx_t* ctx,
                             uint32_t max_fuel,
                             bvm_exec_result_t* out);

/* Returns 1 if native machine code was emitted, 0 if using fallback interpreter. */
BVM_API int bvm_jit_is_native(const bvm_jit_prog_t* jit);

/* Release executable memory and program copy. */
BVM_API void bvm_jit_free(bvm_jit_prog_t* jit);

#ifdef __cplusplus
}
#endif

#endif /* BVM_JIT_H */
