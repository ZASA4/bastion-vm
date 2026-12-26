#ifndef BVM_JIT_X86_HPP
#define BVM_JIT_X86_HPP

#include "bvm_vm.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <vector>

namespace bvm_jit_x86 {

#if defined(__x86_64__) || defined(_M_X64)
struct X86Asm {
  std::vector<uint8_t> code;
  void e1(uint8_t b) { code.push_back(b); }
  void e2(uint8_t a, uint8_t b) { e1(a); e1(b); }
  void e3(uint8_t a, uint8_t b, uint8_t c) { e1(a); e1(b); e1(c); }
  void e4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) { e1(a); e1(b); e1(c); e1(d); }
  void u32(uint32_t v) { for (int i = 0; i < 4; ++i) e1(static_cast<uint8_t>(v >> (i * 8))); }
  void patch_i32(size_t pos, int32_t v) { std::memcpy(code.data() + pos, &v, 4); }
};

template <typename EnvT>
inline void* emit_x86_64(const bvm_program_t* prog, size_t* out_size) {
  X86Asm a;
  const uint8_t fn_off = static_cast<uint8_t>(offsetof(EnvT, eval_pred));
  const uint8_t mr_off = static_cast<uint8_t>(offsetof(EnvT, matched_rule));
  const uint8_t fu_off = static_cast<uint8_t>(offsetof(EnvT, fuel_used));
  const uint8_t st_off = static_cast<uint8_t>(offsetof(EnvT, status));
  const uint8_t rg_off = static_cast<uint8_t>(offsetof(EnvT, regs));
  // Prologue: push rbx, r12, r13 (3 pushes = 24B -> 16B aligned for call); rbx=env, r12d=0, r13d=max_fuel
  a.e1(0x53); a.e2(0x41, 0x54); a.e2(0x41, 0x55);
  a.e3(0x48, 0x89, 0xfb);  // mov rbx, rdi
  a.e3(0x45, 0x31, 0xe4);  // xor r12d, r12d
  a.e3(0x41, 0x89, 0xf5);  // mov r13d, esi

  std::vector<size_t> pc_off(prog->code_len + 1u, 0);
  struct Fixup { size_t disp_pos; uint32_t target; uint32_t kind; }; // 0=jmp, 1=je, 2=jae_fuel, 3=jmp_epi
  std::vector<Fixup> fixups;

  for (uint32_t pc = 0; pc < prog->code_len; ++pc) {
    pc_off[pc] = a.code.size();
    // cmp r12d, r13d ; jae fuel_fail ; inc r12d
    a.e3(0x45, 0x39, 0xec);
    a.e2(0x0f, 0x83); fixups.push_back({a.code.size(), 0, 2}); a.u32(0);
    a.e3(0x41, 0xff, 0xc4);
    const bvm_insn_t& ins = prog->code[pc];
    switch (ins.op) {
      case BVM_OP_NOP: break;
      case BVM_OP_LOAD_BOOL:
        a.e4(0xc6, 0x43, static_cast<uint8_t>(rg_off + ins.dst), ins.imm != 0 ? 1u : 0u);
        break;
      case BVM_OP_AND:
        a.e3(0x8a, 0x43, static_cast<uint8_t>(rg_off + ins.a));
        a.e3(0x22, 0x43, static_cast<uint8_t>(rg_off + ins.b));
        a.e3(0x88, 0x43, static_cast<uint8_t>(rg_off + ins.dst));
        break;
      case BVM_OP_OR:
        a.e3(0x8a, 0x43, static_cast<uint8_t>(rg_off + ins.a));
        a.e3(0x0a, 0x43, static_cast<uint8_t>(rg_off + ins.b));
        a.e3(0x88, 0x43, static_cast<uint8_t>(rg_off + ins.dst));
        break;
      case BVM_OP_NOT:
        a.e4(0x80, 0x7b, static_cast<uint8_t>(rg_off + ins.a), 0x00);
        a.e3(0x0f, 0x94, 0xc0); // sete al
        a.e3(0x88, 0x43, static_cast<uint8_t>(rg_off + ins.dst));
        break;
      case BVM_OP_JMP:
        a.e1(0xe9); fixups.push_back({a.code.size(), static_cast<uint32_t>(ins.imm), 0}); a.u32(0);
        break;
      case BVM_OP_JZ:
        a.e4(0x80, 0x7b, static_cast<uint8_t>(rg_off + ins.a), 0x00);
        a.e2(0x0f, 0x84); fixups.push_back({a.code.size(), static_cast<uint32_t>(ins.imm), 1}); a.u32(0);
        break;
      case BVM_OP_RET:
        a.e3(0xc7, 0x43, mr_off); a.u32(static_cast<uint32_t>(static_cast<uint64_t>(ins.imm) >> 8));
        a.e1(0xb8); a.u32(static_cast<uint32_t>(ins.imm & 0xff));
        a.e1(0xe9); fixups.push_back({a.code.size(), 0, 3}); a.u32(0);
        break;
      default:
        a.e3(0x48, 0x89, 0xdf); // mov rdi, rbx
        a.e1(0xbe); a.u32(pc);  // mov esi, pc
        a.e3(0xff, 0x53, fn_off); // call [rbx + fn_off]
        a.e3(0x88, 0x43, static_cast<uint8_t>(rg_off + ins.dst));
        break;
    }
  }
  a.e3(0xc7, 0x43, mr_off); a.u32(0xffffffffu);
  a.e1(0xb8); a.u32(BVM_VERDICT_DENY);
  a.e1(0xe9); fixups.push_back({a.code.size(), 0, 3}); a.u32(0);
  const size_t fuel_off = a.code.size();
  a.e3(0xc7, 0x43, st_off); a.u32(1u);
  a.e3(0xc7, 0x43, mr_off); a.u32(0xffffffffu);
  a.e1(0xb8); a.u32(BVM_VERDICT_DENY);
  const size_t epi_off = a.code.size();
  a.e4(0x44, 0x89, 0x63, fu_off); // mov [rbx + fu_off], r12d
  a.e2(0x41, 0x5d); a.e2(0x41, 0x5c); a.e1(0x5b); a.e1(0xc3); // pop r13, r12, rbx; ret

  for (const auto& fx : fixups) {
    const size_t target = fx.kind == 2 ? fuel_off : (fx.kind == 3 ? epi_off : pc_off[fx.target]);
    a.patch_i32(fx.disp_pos, static_cast<int32_t>(target) - static_cast<int32_t>(fx.disp_pos + 4u));
  }
  const size_t bytes = a.code.size();
  void* mem = ::mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return nullptr;
  std::memcpy(mem, a.code.data(), bytes);
  if (::mprotect(mem, bytes, PROT_READ | PROT_EXEC) != 0) { ::munmap(mem, bytes); return nullptr; }
  *out_size = bytes;
  return mem;
}
#endif

}  // namespace bvm_jit_x86

#endif  // BVM_JIT_X86_HPP
