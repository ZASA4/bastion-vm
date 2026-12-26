#include "bvm_jit.h"
#include "bvm_static_verify.h"
#include "vm/jit_x86.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <vector>

#if defined(__APPLE__) && defined(__aarch64__)
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#endif

namespace {

struct JitEnv {
  const bvm_program_t* prog;
  const bvm_request_ctx_t* ctx;
  uint32_t (*eval_pred)(JitEnv* env, uint32_t pc);
  uint32_t matched_rule;
  uint32_t fuel_used;
  uint32_t status;
  uint8_t regs[16];
};

using JitFn = uint32_t (*)(JitEnv* env, uint32_t max_fuel);

inline bool slice_eq(const bvm_program_t* prog, int64_t imm, const char* s) {
  const uint32_t off = static_cast<uint32_t>(static_cast<uint64_t>(imm) >> 32);
  const uint32_t n = static_cast<uint32_t>(static_cast<uint64_t>(imm) & 0xffffffffu);
  if (!s) return n == 0;
  if (std::strlen(s) != n) return false;
  return n == 0 || (off + n <= prog->str_used && std::memcmp(prog->str_pool + off, s, n) == 0);
}

inline bool slice_prefix(const bvm_program_t* prog, int64_t imm, const char* path) {
  const uint32_t off = static_cast<uint32_t>(static_cast<uint64_t>(imm) >> 32);
  const uint32_t n = static_cast<uint32_t>(static_cast<uint64_t>(imm) & 0xffffffffu);
  if (!path) return false;
  if (n == 0) return true;
  if (off + n > prog->str_used) return false;
  const size_t plen = std::strlen(path);
  if (plen < n || std::memcmp(prog->str_pool + off, path, n) != 0) return false;
  return plen == n || path[n] == '/' || prog->str_pool[off + n - 1] == '/';
}

uint32_t jit_eval_pred(JitEnv* env, uint32_t pc) {
  const bvm_insn_t& ins = env->prog->code[pc];
  const bvm_request_ctx_t* ctx = env->ctx;
  switch (ins.op) {
    case BVM_OP_EQ_TOOL: return slice_eq(env->prog, ins.imm, ctx->tool) ? 1u : 0u;
    case BVM_OP_EQ_ROLE: return slice_eq(env->prog, ins.imm, ctx->role) ? 1u : 0u;
    case BVM_OP_PATH_UNDER: return slice_prefix(env->prog, ins.imm, ctx->path) ? 1u : 0u;
    case BVM_OP_TAINT_LE: return static_cast<int64_t>(ctx->taint_level) <= ins.imm ? 1u : 0u;
    case BVM_OP_AMT_LE: case BVM_OP_AMT_LT: case BVM_OP_AMT_GE: case BVM_OP_AMT_GT: {
      double thr = 0.0; std::memcpy(&thr, &ins.imm, sizeof(thr));
      if (ins.op == BVM_OP_AMT_LE) return ctx->amount <= thr ? 1u : 0u;
      if (ins.op == BVM_OP_AMT_LT) return ctx->amount < thr ? 1u : 0u;
      if (ins.op == BVM_OP_AMT_GE) return ctx->amount >= thr ? 1u : 0u;
      return ctx->amount > thr ? 1u : 0u;
    }
    default: return 0u;
  }
}

#if defined(__aarch64__)
struct ArmAsm {
  std::vector<uint32_t> code;
  void emit(uint32_t ins) { code.push_back(ins); }
  void movz_w(uint32_t rd, uint16_t imm, uint32_t shift = 0) {
    emit(0x52800000u | (shift << 21) | (uint32_t(imm) << 5) | rd);
  }
  void movk_w(uint32_t rd, uint16_t imm, uint32_t shift) {
    emit(0x72800000u | (shift << 21) | (uint32_t(imm) << 5) | rd);
  }
  void mov_w32(uint32_t rd, uint32_t v) {
    movz_w(rd, static_cast<uint16_t>(v & 0xffffu), 0);
    if (v >> 16) movk_w(rd, static_cast<uint16_t>(v >> 16), 1);
  }
  void ldrb_off(uint32_t rt, uint32_t rn, uint32_t off) { emit(0x39400000u | (off << 10) | (rn << 5) | rt); }
  void strb_off(uint32_t rt, uint32_t rn, uint32_t off) { emit(0x39000000u | (off << 10) | (rn << 5) | rt); }
  void str_w(uint32_t rt, uint32_t rn, uint32_t off) { emit(0xb9000000u | ((off / 4u) << 10) | (rn << 5) | rt); }
  void ldr_x(uint32_t rt, uint32_t rn, uint32_t off) { emit(0xf9400000u | ((off / 8u) << 10) | (rn << 5) | rt); }
  void b_rel(int32_t delta_ins) { emit(0x14000000u | (static_cast<uint32_t>(delta_ins) & 0x03ffffffu)); }
  void b_cond(uint32_t cond, int32_t delta_ins) {
    emit(0x54000000u | ((static_cast<uint32_t>(delta_ins) & 0x7ffffu) << 5) | cond);
  }
};

void* emit_arm64(const bvm_program_t* prog, size_t* out_size) {
  ArmAsm a;
  const uint32_t fn_off = static_cast<uint32_t>(offsetof(JitEnv, eval_pred));
  const uint32_t mr_off = static_cast<uint32_t>(offsetof(JitEnv, matched_rule));
  const uint32_t fu_off = static_cast<uint32_t>(offsetof(JitEnv, fuel_used));
  const uint32_t st_off = static_cast<uint32_t>(offsetof(JitEnv, status));
  const uint32_t rg_off = static_cast<uint32_t>(offsetof(JitEnv, regs));
  // Prologue: save fp, lr, x19, x20, x21, x22; x19=env, w20=0(fuel), w21=max_fuel
  a.emit(0xa9bd7bfdu); a.emit(0xa90153f3u); a.emit(0xa9025bf5u);
  a.emit(0xaa0003f3u); a.emit(0x52800014u); a.emit(0x2a0103f5u);

  std::vector<size_t> pc_off(prog->code_len + 1u, 0);
  struct Fixup { size_t idx; uint32_t target; uint32_t kind; }; // 0=b, 1=b.eq, 2=b.hs_fuel, 3=b_epi, 4=b_fall
  std::vector<Fixup> fixups;

  for (uint32_t pc = 0; pc < prog->code_len; ++pc) {
    pc_off[pc] = a.code.size();
    // Fuel check: cmp w20, w21; b.hs fuel_fail; add w20, w20, #1
    a.emit(0x6b15029fu);
    fixups.push_back({a.code.size(), 0, 2}); a.emit(0);
    a.emit(0x11000694u);
    const bvm_insn_t& ins = prog->code[pc];
    switch (ins.op) {
      case BVM_OP_NOP: break;
      case BVM_OP_LOAD_BOOL:
        a.movz_w(9, ins.imm != 0 ? 1u : 0u);
        a.strb_off(9, 19, rg_off + ins.dst);
        break;
      case BVM_OP_AND:
        a.ldrb_off(9, 19, rg_off + ins.a); a.ldrb_off(10, 19, rg_off + ins.b);
        a.emit(0x0a0a0129u); a.strb_off(9, 19, rg_off + ins.dst);
        break;
      case BVM_OP_OR:
        a.ldrb_off(9, 19, rg_off + ins.a); a.ldrb_off(10, 19, rg_off + ins.b);
        a.emit(0x2a0a0129u); a.strb_off(9, 19, rg_off + ins.dst);
        break;
      case BVM_OP_NOT:
        a.ldrb_off(9, 19, rg_off + ins.a);
        a.emit(0x7100013fu); a.emit(0x1a9f17e9u); // cmp w9,#0; cset w9,eq
        a.strb_off(9, 19, rg_off + ins.dst);
        break;
      case BVM_OP_JMP:
        fixups.push_back({a.code.size(), static_cast<uint32_t>(ins.imm), 0}); a.emit(0);
        break;
      case BVM_OP_JZ:
        a.ldrb_off(9, 19, rg_off + ins.a);
        a.emit(0x7100013fu);
        fixups.push_back({a.code.size(), static_cast<uint32_t>(ins.imm), 1}); a.emit(0);
        break;
      case BVM_OP_RET:
        a.mov_w32(9, static_cast<uint32_t>(static_cast<uint64_t>(ins.imm) >> 8));
        a.str_w(9, 19, mr_off);
        a.movz_w(0, static_cast<uint16_t>(ins.imm & 0xff));
        fixups.push_back({a.code.size(), 0, 3}); a.emit(0);
        break;
      default:
        a.emit(0xaa1303e0u); a.mov_w32(1, pc);
        a.ldr_x(16, 19, fn_off); a.emit(0xd63f0200u); // blr x16
        a.strb_off(0, 19, rg_off + ins.dst);
        break;
    }
  }
  // Fallthrough DENY
  const size_t fall_off = a.code.size();
  a.mov_w32(9, 0xffffffffu); a.str_w(9, 19, mr_off);
  a.movz_w(0, BVM_VERDICT_DENY);
  fixups.push_back({a.code.size(), 0, 3}); a.emit(0);
  // Fuel fail
  const size_t fuel_off = a.code.size();
  a.movz_w(9, 1); a.str_w(9, 19, st_off);
  a.mov_w32(9, 0xffffffffu); a.str_w(9, 19, mr_off);
  a.movz_w(0, BVM_VERDICT_DENY);
  // Epilogue
  const size_t epi_off = a.code.size();
  a.str_w(20, 19, fu_off);
  a.emit(0xa9425bf5u); a.emit(0xa94153f3u); a.emit(0xa8c37bfdu); a.emit(0xd65f03c0u);
  (void)fall_off;
  for (const auto& fx : fixups) {
    const int32_t target = static_cast<int32_t>(
        fx.kind == 2 ? fuel_off : (fx.kind == 3 ? epi_off : pc_off[fx.target]));
    const int32_t d = target - static_cast<int32_t>(fx.idx);
    a.code[fx.idx] = (fx.kind == 1) ? (0x54000000u | ((static_cast<uint32_t>(d) & 0x7ffffu) << 5) | 0u)
                   : (fx.kind == 2) ? (0x54000000u | ((static_cast<uint32_t>(d) & 0x7ffffu) << 5) | 2u)
                                    : (0x14000000u | (static_cast<uint32_t>(d) & 0x03ffffffu));
  }
  const size_t bytes = a.code.size() * sizeof(uint32_t);
  int mflags = MAP_PRIVATE | MAP_ANONYMOUS;
#if defined(__APPLE__) && defined(MAP_JIT)
  mflags |= MAP_JIT;
  void* mem = ::mmap(nullptr, bytes, PROT_READ | PROT_WRITE | PROT_EXEC, mflags, -1, 0);
  if (mem == MAP_FAILED) return nullptr;
  pthread_jit_write_protect_np(0);
  std::memcpy(mem, a.code.data(), bytes);
  pthread_jit_write_protect_np(1);
  sys_icache_invalidate(mem, bytes);
#else
  void* mem = ::mmap(nullptr, bytes, PROT_READ | PROT_WRITE, mflags, -1, 0);
  if (mem == MAP_FAILED) return nullptr;
  std::memcpy(mem, a.code.data(), bytes);
  if (::mprotect(mem, bytes, PROT_READ | PROT_EXEC) != 0) { ::munmap(mem, bytes); return nullptr; }
  __builtin___clear_cache(static_cast<char*>(mem), static_cast<char*>(mem) + bytes);
#endif
  *out_size = bytes;
  return mem;
}
#endif

}  // namespace

struct bvm_jit_prog {
  bvm_program_t prog{};
  void* code = nullptr;
  size_t code_size = 0;
  int is_native = 0;
};

extern "C" {

BVM_API int32_t bvm_jit_compile(const bvm_program_t* prog, bvm_jit_prog_t** out_jit) {
  if (!prog || !out_jit) return BVM_ERR_INVALID_ARG;
  const int32_t vr = bvm_verify_bytecode(prog, nullptr);
  if (vr != BVM_OK) return vr;
  auto* j = new bvm_jit_prog();
  j->prog = *prog;
#if defined(__aarch64__)
  j->code = emit_arm64(&j->prog, &j->code_size);
  j->is_native = (j->code != nullptr) ? 1 : 0;
#elif defined(__x86_64__) || defined(_M_X64)
  j->code = bvm_jit_x86::emit_x86_64<JitEnv>(&j->prog, &j->code_size);
  j->is_native = (j->code != nullptr) ? 1 : 0;
#else
  j->is_native = 0;
#endif
  *out_jit = j;
  return BVM_OK;
}

BVM_API int32_t bvm_jit_exec(const bvm_jit_prog_t* jit, const bvm_request_ctx_t* ctx,
                             uint32_t max_fuel, bvm_exec_result_t* out) {
  if (!jit || !ctx || !out) return BVM_ERR_INVALID_ARG;
  if (max_fuel == 0) return BVM_ERR_FUEL_EXHAUSTED;
#if defined(__aarch64__) || defined(__x86_64__) || defined(_M_X64)
  if (jit->is_native && jit->code != nullptr) {
    JitEnv env;
    env.prog = &jit->prog; env.ctx = ctx; env.eval_pred = &jit_eval_pred;
    env.matched_rule = 0; env.fuel_used = 0; env.status = 0;
    const uint32_t verdict = reinterpret_cast<JitFn>(jit->code)(&env, max_fuel);
    out->verdict = static_cast<uint8_t>(verdict & 0xffu);
    out->fuel_used = env.fuel_used; out->matched_rule = env.matched_rule;
    return env.status == 0 ? BVM_OK : BVM_ERR_FUEL_EXHAUSTED;
  }
#endif
  (void)&jit_eval_pred;
  return bvm_exec(&jit->prog, ctx, max_fuel, out);
}
BVM_API int bvm_jit_is_native(const bvm_jit_prog_t* jit) { return jit ? jit->is_native : 0; }
BVM_API void bvm_jit_free(bvm_jit_prog_t* jit) {
  if (!jit) return;
  if (jit->code != nullptr && jit->code_size > 0) ::munmap(jit->code, jit->code_size);
  delete jit;
}
}  // extern "C"
