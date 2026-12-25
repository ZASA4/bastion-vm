#include "bvm_ifc.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {

void check_i(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[ifc]: %s\n", name); ++fails; }
}

void sign_declass(uint64_t node_id, uint32_t new_label, const uint8_t sk[64], uint8_t sig[64]) {
  uint8_t msg[16]{};
  std::memcpy(msg, "BVM_DCL!", 8);
  for (int i = 0; i < 4; ++i) msg[8 + i] = static_cast<uint8_t>((node_id >> (i * 8)) & 0xffu);
  for (int i = 0; i < 4; ++i) msg[12 + i] = static_cast<uint8_t>((new_label >> (i * 8)) & 0xffu);
  bvm_ed25519_sign(msg, sizeof(msg), sk, sig);
}

}  // namespace

int run_ifc_tests() {
  int fails = 0;
  uint8_t seed[32]{}; seed[0] = 0x77;
  uint8_t pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);

  bvm_ifc_engine_t* eng = bvm_ifc_create(pk);

  // 500 multi-hop indirect injection & secret-exfiltration scenarios
  int blocked = 0;
  for (uint64_t s = 0; s < 500; ++s) {
    const uint64_t base = s * 100 + 1;
    if (s % 2 == 0) {
      // Secret data flowing through 4..8 hops to HTTP_OUT sink
      bvm_ifc_label_node(eng, base, BVM_CONF_SECRET, "db_secret");
      uint64_t hops = 4 + (s % 5);
      for (uint64_t h = 0; h < hops; ++h) {
        bvm_ifc_add_edge(eng, base + h, base + h + 1);
      }
      if (bvm_ifc_check_sink(eng, base + hops, BVM_SINK_HTTP_OUT, BVM_CONF_PUBLIC, 0) == BVM_ERR_TAINT_VIOLATION) {
        ++blocked;
      }
    } else {
      // Untrusted external RAG chunk flowing through cycle + hops to SHELL/SQL/FIN_TX
      bvm_ifc_label_node(eng, base, BVM_CONF_PUBLIC | BVM_TAINT_UNTRUSTED_EXT, "web_rag");
      bvm_ifc_add_edge(eng, base, base + 1);
      bvm_ifc_add_edge(eng, base + 1, base + 2);
      bvm_ifc_add_edge(eng, base + 2, base + 1);  // cycle
      bvm_ifc_add_edge(eng, base + 2, base + 3);
      uint32_t sink = static_cast<uint32_t>(s % 5);
      if (bvm_ifc_check_sink(eng, base + 3, sink, BVM_CONF_INTERNAL, 0) == BVM_ERR_TAINT_VIOLATION) {
        ++blocked;
      }
    }
  }
  check_i(blocked == 500, "500/500 multi-hop non-interference enforced", fails);

  // Verified declassifier gate allows flow; forged signature rejects
  const uint64_t dsrc = 900001, dgate = 900002, dsink = 900003;
  bvm_ifc_label_node(eng, dsrc, BVM_CONF_SECRET | BVM_TAINT_UNTRUSTED_EXT, "pii");
  bvm_ifc_add_edge(eng, dsrc, dgate);
  bvm_ifc_add_edge(eng, dgate, dsink);
  uint8_t bad_sig[64]{};
  check_i(bvm_ifc_declassify(eng, dgate, BVM_CONF_PUBLIC, bad_sig) == BVM_ERR_AUTH_FAIL,
          "forged declass rejected", fails);
  check_i(bvm_ifc_check_sink(eng, dsink, BVM_SINK_HTTP_OUT, BVM_CONF_PUBLIC, 0) == BVM_ERR_TAINT_VIOLATION,
          "still blocked before declass", fails);
  uint8_t good_sig[64]{};
  sign_declass(dgate, BVM_CONF_PUBLIC, sk, good_sig);
  check_i(bvm_ifc_declassify(eng, dgate, BVM_CONF_PUBLIC, good_sig) == BVM_OK,
          "verified declass ok", fails);
  check_i(bvm_ifc_check_sink(eng, dsink, BVM_SINK_HTTP_OUT, BVM_CONF_PUBLIC, 0) == BVM_OK,
          "sink allowed after verified declass", fails);

  bvm_ifc_destroy(eng);
  return fails;
}
