#include "bvm_ledger.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void check_lg(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[ledger]: %s\n", name); ++fails; }
}

}  // namespace

int run_ledger_tests() {
  int fails = 0;
  uint8_t seed[32]{}, pk[32]{}, sk[64]{};
  seed[0] = 0x88;
  bvm_ed25519_keypair(seed, pk, sk);

  bvm_ledger_t* ledger = bvm_ledger_create(sk);
  bvm_ledger_receipt_t rec{};
  for (uint64_t i = 0; i < 256; ++i) {
    const std::string secret = "CONFIDENTIAL_PROMPT_DATA_" + std::to_string(i);
    check_lg(bvm_ledger_append(ledger, 1700000000 + i, static_cast<uint8_t>(i % 3),
                               "acme", (i % 2 == 0) ? "read" : "wire",
                               reinterpret_cast<const uint8_t*>(secret.data()),
                               secret.size(), (i == 255) ? &rec : nullptr) == BVM_OK,
             "append ok", fails);
  }
  check_lg(bvm_ledger_count(ledger) == 256, "count == 256", fails);
  check_lg(bvm_ledger_verify_all(ledger, pk) == BVM_OK, "full chain + Ed25519 valid", fails);
  check_lg(bvm_ledger_verify_receipt(&rec, pk) == BVM_OK, "receipt Ed25519 valid", fails);

  // Selective-disclosure Merkle inclusion proofs for verdict leaves
  for (uint64_t idx : {0ULL, 1ULL, 127ULL, 255ULL}) {
    bvm_merkle_proof_t proof{};
    check_lg(bvm_ledger_prove_verdict(ledger, idx, &proof) == BVM_OK, "prove verdict ok", fails);
    check_lg(bvm_ledger_verify_proof(&proof, rec.merkle_root) == BVM_OK, "verify inclusion ok", fails);
    // Tamper 1 bit of proof -> must reject
    bvm_merkle_proof_t bad_p = proof;
    bad_p.leaf_hash[0] ^= 1;
    check_lg(bvm_ledger_verify_proof(&bad_p, rec.merkle_root) == BVM_ERR_TAMPERED, "tampered leaf reject", fails);
    bvm_merkle_proof_t bad_s = proof;
    bad_s.siblings[0][0] ^= 0x80;
    check_lg(bvm_ledger_verify_proof(&bad_s, rec.merkle_root) == BVM_ERR_TAMPERED, "tampered sibling reject", fails);
  }

  // Tamper receipt signature & root
  bvm_ledger_receipt_t bad_r = rec;
  bad_r.merkle_root[5] ^= 1;
  check_lg(bvm_ledger_verify_receipt(&bad_r, pk) == BVM_ERR_AUTH_FAIL, "tampered root reject", fails);

  uint8_t wrong_pk[32]{};
  check_lg(bvm_ledger_verify_receipt(&rec, wrong_pk) == BVM_ERR_AUTH_FAIL, "wrong pk reject", fails);

  bvm_ledger_destroy(ledger);
  return fails;
}
