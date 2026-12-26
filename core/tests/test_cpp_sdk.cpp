#include "bastion_vm.hpp"

#include <cstdio>
#include <cstring>

namespace {
int g_fail = 0;
void chk(bool c, const char* m) {
  if (!c) { std::fprintf(stderr, "FAIL[cpp_sdk]: %s\n", m); ++g_fail; }
}
}  // namespace

int run_cpp_sdk_tests() {
  g_fail = 0;
  chk(bvm::version() == "1.0.0", "version 1.0.0");

  bvm::EnclaveBuffer eb(64);
  std::memset(eb.data(), 0x5A, eb.size());
  chk(eb.intact(), "enclave intact");

  bvm::JitPolicy jp("DENY when tool == \"shell\"\nALLOW when tool == \"read\"\n");
  chk(jp.eval("shell").verdict == BVM_VERDICT_DENY, "jit deny shell");
  chk(jp.eval("read").verdict == BVM_VERDICT_ALLOW, "jit allow read");

  uint8_t seed[32]{0x11}, pk[32]{}, sk[64]{}, mk[32]{0x22};
  bvm_ed25519_keypair(seed, pk, sk);
  bvm::MeterLedger ml(sk);
  ml.record("t1", "0.01", "0.25");
  auto st = ml.export_statement("t1");
  chk(bvm_meter_verify_statement(&st, pk) == BVM_OK, "meter statement verified");

  bvm::ShmRing ring(8);
  bvm_shm_envelope_t env{}; env.seq = 7; env.len = 2; env.payload[0] = 'o'; env.payload[1] = 'k';
  bvm_shm_envelope_t out{};
  chk(ring.push(env) == BVM_OK && ring.pop(out) == BVM_OK && out.seq == 7, "shm ring");

  bvm::TenantManager tm(mk);
  chk(tm.register_tenant("t1", "ALLOW when tool == \"read\"\n") == BVM_OK, "tenant reg");
  bvm_request_ctx_t ctx{"read", "agent", "/ws", 0.0, 0};
  bvm_exec_result_t er{};
  chk(tm.eval("t1", ctx, er) == BVM_OK && er.verdict == BVM_VERDICT_ALLOW, "tenant eval");
  tm.quarantine("t1", true);
  chk(tm.eval("t1", ctx, er) != BVM_OK, "tenant quarantined");

  chk(bvm::sql_blocked("DR/**/OP TABLE users"), "sql blocked");
  chk(!bvm::sql_blocked("SELECT id FROM t WHERE id = 1"), "sql safe");
  chk(bvm::shell_blocked("c'u'r'l' $(cat /etc/passwd)"), "shell blocked");
  chk(!bvm::shell_blocked("ls -la /ws"), "shell safe");
  chk(bvm::pack_conflict_free(BVM_PACK_PCI_DSS_4), "pci pack clean");
  return g_fail;
}
