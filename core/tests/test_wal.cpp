#include "bvm_wal.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

void check_w(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[wal]: %s\n", name); ++fails; }
}

void test_rfc6962_consistency(int& fails) {
  constexpr uint64_t N = 200;
  std::vector<uint8_t> leaves(N * 32u);
  for (uint64_t i = 0; i < N; ++i) {
    uint8_t msg[8]{};
    for (int b = 0; b < 8; ++b) msg[b] = static_cast<uint8_t>((i >> (b * 8)) & 0xffu);
    bvm_sha256(msg, 8, leaves.data() + i * 32u);
  }
  const uint64_t pairs[4][2] = {{1, 8}, {7, 16}, {32, 100}, {64, 200}};
  for (int p = 0; p < 4; ++p) {
    const uint64_t m = pairs[p][0], n = pairs[p][1];
    uint8_t r1[32]{}, r2[32]{};
    bvm_merkle_root_rfc6962(leaves.data(), m, r1);
    bvm_merkle_root_rfc6962(leaves.data(), n, r2);
    bvm_rfc6962_proof_t proof{};
    check_w(bvm_merkle_prove_consistency(leaves.data(), m, n, &proof) == BVM_OK, "prove ok", fails);
    check_w(bvm_merkle_verify_consistency(r1, r2, &proof) == BVM_OK, "verify ok", fails);

    // Mutate any leaf < m and prove consistency fails against original r1.
    auto tampered = leaves;
    tampered[0] ^= 0x01u;
    uint8_t r2_bad[32]{};
    bvm_merkle_root_rfc6962(tampered.data(), n, r2_bad);
    check_w(bvm_merkle_verify_consistency(r1, r2_bad, &proof) == BVM_ERR_TAMPERED,
            "mutated leaf rejected", fails);
  }
}

void test_wal_crash_and_tamper(int& fails) {
  namespace fs = std::filesystem;
  const fs::path p = fs::temp_directory_path() / ("bvm_wal_test_" + std::to_string(::getpid()) + ".wal");
  std::error_code ec;
  fs::remove(p, ec);

  const uint8_t key[32]{0x33, 0x44};
  const uint8_t seed[32]{0x88};
  uint8_t pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);

  bvm_wal_t* wal = bvm_wal_open(p.c_str(), key);
  check_w(wal != nullptr, "wal open", fails);
  uint8_t root200[32]{};
  for (uint64_t i = 0; i < 200; ++i) {
    const std::string entry = "audit-event-" + std::to_string(i);
    uint64_t seq = 0;
    check_w(bvm_wal_append(wal, reinterpret_cast<const uint8_t*>(entry.data()), entry.size(), &seq, root200) == BVM_OK,
            "wal append", fails);
    check_w(seq == i, "wal seq monotonic", fails);
  }
  bvm_regulator_bundle_t bundle{};
  check_w(bvm_wal_export_bundle(wal, 64, 200, sk, &bundle) == BVM_OK, "export bundle", fails);
  check_w(bvm_wal_verify_bundle(&bundle, pk) == BVM_OK, "verify bundle ok", fails);
  bundle.first_root[0] ^= 1;
  check_w(bvm_wal_verify_bundle(&bundle, pk) == BVM_ERR_AUTH_FAIL, "tampered bundle rejected", fails);
  bvm_wal_close(wal);

  // Simulate torn-tail crash (partial frame bytes appended).
  {
    std::ofstream f(p, std::ios::binary | std::ios::app);
    const char torn[19] = {'B', 'W', 'A', 'L', 0x40, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    f.write(torn, sizeof(torn));
  }
  wal = bvm_wal_open(p.c_str(), key);
  bvm_wal_stats_t stats{};
  check_w(bvm_wal_recover(wal, &stats) == BVM_OK, "wal recover torn tail ok", fails);
  check_w(stats.recovered_count == 200, "wal recovered 200 entries", fails);
  check_w(stats.truncated_tail_bytes == 19, "wal truncated 19 torn bytes", fails);
  check_w(std::memcmp(stats.merkle_root, root200, 32) == 0, "wal root matches pre-crash", fails);
  bvm_wal_close(wal);

  // Simulate mid-file 1-bit disk corruption -> must detect TAMPERED.
  {
    std::fstream f(p, std::ios::in | std::ios::out | std::ios::binary);
    f.seekg(80);
    char b = 0;
    f.read(&b, 1);
    b ^= 0x01;
    f.seekp(80);
    f.write(&b, 1);
  }
  wal = bvm_wal_open(p.c_str(), key);
  check_w(bvm_wal_recover(wal, &stats) == BVM_ERR_TAMPERED, "wal detects 1-bit corruption", fails);
  bvm_wal_close(wal);
  fs::remove(p, ec);
}

}  // namespace

int run_wal_tests() {
  int fails = 0;
  test_rfc6962_consistency(fails);
  test_wal_crash_and_tamper(fails);
  return fails;
}
