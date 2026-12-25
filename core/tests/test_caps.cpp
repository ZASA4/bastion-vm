#include "bvm_caps.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {

bvm_cap_caveat_t make_cav(const char* agent, const char* tools, const char* path,
                          double usd, uint64_t exp, uint8_t no_net) {
  bvm_cap_caveat_t c{};
  std::strncpy(c.agent_id, agent, sizeof(c.agent_id) - 1);
  std::strncpy(c.allowed_tools, tools, sizeof(c.allowed_tools) - 1);
  std::strncpy(c.path_prefix, path, sizeof(c.path_prefix) - 1);
  c.max_usd = usd;
  c.expiry_epoch = exp;
  c.no_network = no_net;
  return c;
}

void check_cap(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[caps]: %s\n", name); ++fails; }
}

}  // namespace

int run_caps_tests() {
  int fails = 0;
  uint8_t root_key[32]{}, seed[32]{}, pk[32]{}, sk[64]{};
  root_key[0] = 0x11; seed[0] = 0x22;
  bvm_ed25519_keypair(seed, pk, sk);

  // 4-hop chain: Orchestrator -> Planner -> Coder -> Tool
  bvm_cap_token_t t0{}, t1{}, t2{}, t3{};
  auto c0 = make_cav("*", "read,write,search,http", "/repo", 100.0, 2000, 0);
  auto c1 = make_cav("planner", "read,write,search", "/repo/src", 50.0, 1800, 1);
  auto c2 = make_cav("coder", "read,write", "/repo/src/core", 10.0, 1500, 1);
  auto c3 = make_cav("tool-fs", "read", "/repo/src/core", 2.0, 1200, 1);

  check_cap(bvm_cap_mint(&c0, root_key, sk, &t0) == BVM_OK, "mint root", fails);
  check_cap(bvm_cap_attenuate(&t0, &c1, &t1) == BVM_OK, "attenuate planner", fails);
  check_cap(bvm_cap_attenuate(&t1, &c2, &t2) == BVM_OK, "attenuate coder", fails);
  check_cap(bvm_cap_attenuate(&t2, &c3, &t3) == BVM_OK, "attenuate tool", fails);

  bvm_cap_request_t ok_req{"tool-fs", "read", "/repo/src/core/a.cpp", 1.5, 1100, 0};
  check_cap(bvm_cap_verify(&t3, pk, &ok_req) == BVM_OK, "valid 4-hop verified", fails);

  // Reject widening attempts offline
  bvm_cap_token_t bad{};
  check_cap(bvm_cap_attenuate(&t3, &c2, &bad) == BVM_ERR_CAP_DENIED, "reject widening", fails);
  auto net_widen = make_cav("tool-fs", "read", "/repo/src/core", 1.0, 1150, 0);
  check_cap(bvm_cap_attenuate(&t3, &net_widen, &bad) == BVM_ERR_CAP_DENIED, "reject no_network drop", fails);
  auto usd_widen = make_cav("tool-fs", "read", "/repo/src/core", 5.0, 1150, 1);
  check_cap(bvm_cap_attenuate(&t3, &usd_widen, &bad) == BVM_ERR_CAP_DENIED, "reject usd raise", fails);

  // Reject truncation, expiry replay, network, path escape, and 1-bit forgery
  bvm_cap_token_t trunc = t3;
  trunc.caveat_count = 2;
  check_cap(bvm_cap_verify(&trunc, pk, &ok_req) == BVM_ERR_TAMPERED, "reject truncation", fails);

  bvm_cap_request_t exp_req{"tool-fs", "read", "/repo/src/core/a.cpp", 1.0, 1201, 0};
  check_cap(bvm_cap_verify(&t3, pk, &exp_req) == BVM_ERR_CAP_DENIED, "reject expired", fails);
  bvm_cap_request_t net_req{"tool-fs", "read", "/repo/src/core/a.cpp", 1.0, 1100, 1};
  check_cap(bvm_cap_verify(&t3, pk, &net_req) == BVM_ERR_CAP_DENIED, "reject network", fails);
  bvm_cap_request_t esc_req{"tool-fs", "read", "/repo/src/core_evil/a.cpp", 1.0, 1100, 0};
  check_cap(bvm_cap_verify(&t3, pk, &esc_req) == BVM_ERR_CAP_DENIED, "reject path escape", fails);

  bvm_cap_token_t forged = t3;
  forged.chain_mac[0] ^= 1;
  check_cap(bvm_cap_verify(&forged, pk, &ok_req) == BVM_ERR_TAMPERED, "reject mac forgery", fails);
  bvm_cap_token_t forged_sig = t3;
  forged_sig.root_sig[10] ^= 0x40;
  check_cap(bvm_cap_verify(&forged_sig, pk, &ok_req) == BVM_ERR_AUTH_FAIL, "reject sig forgery", fails);

  return fails;
}
