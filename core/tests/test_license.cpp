#include "bvm_license.h"
#include "bvm_arena.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>

namespace {

void check_lc(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[license]: %s\n", name); ++fails; }
}

}  // namespace

int run_license_tests() {
  int fails = 0;
  uint8_t seed[32]{}, pk[32]{}, sk[64]{};
  seed[0] = 0xC3;
  bvm_ed25519_keypair(seed, pk, sk);

  bvm_license_payload_t pl{};
  pl.magic = BVM_LICENSE_MAGIC;
  pl.tier = BVM_TIER_PRO;
  pl.max_tenants = 10;
  pl.feature_mask = BVM_FEAT_CORE_VM | BVM_FEAT_IFC_TAINT | BVM_FEAT_SHADOW_REPLAY;
  pl.issued_epoch = 1700000000;
  pl.expiry_epoch = 1800000000;
  std::strncpy(pl.licensee, "Acme AI Corp", sizeof(pl.licensee) - 1);

  bvm_license_key_t lic{};
  check_lc(bvm_license_sign(&pl, sk, &lic) == BVM_OK, "sign pro license ok", fails);
  check_lc(bvm_license_verify(&lic, pk, 1750000000, BVM_FEAT_IFC_TAINT) == BVM_OK,
           "valid pro license verified", fails);
  check_lc(bvm_license_verify(&lic, pk, 1750000000, BVM_FEAT_QUORUM) == BVM_ERR_LICENSE,
           "pro denies enterprise quorum feature", fails);
  check_lc(bvm_license_tier_allows_tenants(&lic, 10) == BVM_OK, "10 tenants ok", fails);
  check_lc(bvm_license_tier_allows_tenants(&lic, 11) == BVM_ERR_LICENSE, "11 tenants denied", fails);

  // Expired license rejected
  check_lc(bvm_license_verify(&lic, pk, 1800000001, BVM_FEAT_CORE_VM) == BVM_ERR_LICENSE,
           "expired license rejected", fails);

  // Tier escalation rejected
  bvm_license_key_t esc = lic;
  esc.payload.tier = BVM_TIER_ENTERPRISE;
  esc.payload.feature_mask |= BVM_FEAT_QUORUM;
  check_lc(bvm_license_verify(&esc, pk, 1750000000, BVM_FEAT_QUORUM) == BVM_ERR_LICENSE,
           "tier escalation rejected", fails);

  // 1-bit tampered signature rejected
  bvm_license_key_t tamp = lic;
  tamp.signature[7] ^= 0x20;
  check_lc(bvm_license_verify(&tamp, pk, 1750000000, BVM_FEAT_CORE_VM) == BVM_ERR_LICENSE,
           "1-bit tampered key rejected", fails);

  // Arena smoke test
  alignas(16) uint8_t buf[256]{};
  bvm_arena_t ar{};
  check_lc(bvm_arena_init(&ar, buf, sizeof(buf)) == BVM_OK, "arena init ok", fails);
  void* p1 = bvm_arena_alloc(&ar, 32, 16);
  void* p2 = bvm_arena_alloc(&ar, 64, 16);
  check_lc(p1 != nullptr && p2 != nullptr && bvm_arena_used(&ar) == 96, "arena alloc aligned", fails);
  check_lc(bvm_arena_alloc(&ar, 256, 16) == nullptr, "arena overflow guarded", fails);
  bvm_arena_reset(&ar);
  check_lc(bvm_arena_used(&ar) == 0, "arena reset ok", fails);

  return fails;
}
