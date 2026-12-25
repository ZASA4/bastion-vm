#include "bvm_post.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

namespace {

void check_pt(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[post]: %s\n", name); ++fails; }
}

std::string exe_path_test() {
#if defined(__APPLE__)
  uint32_t sz = 0;
  _NSGetExecutablePath(nullptr, &sz);
  std::string p(sz, '\0');
  _NSGetExecutablePath(p.data(), &sz);
  const size_t nul = p.find('\0');
  if (nul != std::string::npos) p.resize(nul);
  return p;
#else
  char buf[4096]{};
  const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  return n > 0 ? std::string(buf, static_cast<size_t>(n)) : std::string{};
#endif
}

}  // namespace

int run_post_tests() {
  int fails = 0;
  uint8_t seed[32]{0x55}, pk[32]{}, sk[64]{};
  bvm_ed25519_keypair(seed, pk, sk);

  bvm_post_set_fault_inject(0u);
  bvm_post_report_t rep{};
  check_pt(bvm_post_run(sk, &rep) == BVM_OK, "post run ok", fails);
  check_pt(rep.passed == 1u && rep.kat_mask == BVM_POST_KAT_ALL, "all 8 kats pass", fails);
  check_pt(rep.binary_digest_ok == 1u, "binary digest ok", fails);
  check_pt(bvm_post_verify_report(&rep, pk) == BVM_OK, "attestation receipt verified", fails);

  // Verify binary SHA-256 matches on-disk executable
  std::ifstream f(exe_path_test(), std::ios::binary | std::ios::ate);
  if (f) {
    const std::streamsize sz = f.tellg();
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> data(static_cast<size_t>(sz));
    f.read(reinterpret_cast<char*>(data.data()), sz);
    uint8_t expected[32]{};
    bvm_sha256(data.data(), data.size(), expected);
    check_pt(std::memcmp(expected, rep.binary_sha256, 32) == 0, "binary digest matches disk", fails);
  } else {
    check_pt(false, "open self executable", fails);
  }

  // Tampered receipt rejected
  bvm_post_report_t bad = rep;
  bad.signature[0] ^= 0x40u;
  check_pt(bvm_post_verify_report(&bad, pk) == BVM_ERR_AUTH_FAIL, "tampered receipt rejected", fails);

  // Fault injection forces deterministic BVM_ERR_POST_FAILED fail-closed lockout
  bvm_post_set_fault_inject(BVM_POST_KAT_MLKEM768);
  bvm_post_report_t frep{};
  check_pt(bvm_post_run(sk, &frep) == BVM_ERR_POST_FAILED, "fault inject fails closed", fails);
  check_pt(frep.passed == 0u && (frep.kat_mask & BVM_POST_KAT_MLKEM768) == 0u, "mlkem bit cleared", fails);
  check_pt(bvm_post_verify_report(&frep, pk) == BVM_ERR_POST_FAILED, "failed receipt rejected", fails);
  bvm_post_set_fault_inject(0u);
  return fails;
}
