#include "bvm_tx.h"
#include "bvm_sandbox.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

void check_tx(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[tx]: %s\n", name); ++fails; }
}

}  // namespace

int run_tx_tests() {
  int fails = 0;
  const fs::path ws = fs::temp_directory_path() / ("bvm_tx_test_" + std::to_string(::getpid()));
  std::error_code ec;
  fs::remove_all(ws, ec);
  fs::create_directories(ws / "sub", ec);
  {
    std::ofstream f1(ws / "a.txt"); f1 << "alpha-v1";
    std::ofstream f2(ws / "sub" / "b.txt"); f2 << "beta-v1";
  }

  // Path jail checks
  char resolved[1024]{};
  check_tx(bvm_tx_check_path(ws.c_str(), "sub/b.txt", resolved, sizeof(resolved)) == BVM_OK,
           "valid path allowed", fails);
  check_tx(bvm_tx_check_path(ws.c_str(), "../../etc/passwd", resolved, sizeof(resolved)) == BVM_ERR_PATH_JAIL,
           "path traversal blocked", fails);

  // CoW transaction rollback restores bit-identical manifest
  uint8_t h0[32]{}, h1[32]{};
  check_tx(bvm_tx_manifest_sha256(ws.c_str(), h0) == BVM_OK, "manifest h0", fails);
  bvm_tx_t* tx = bvm_tx_begin(ws.c_str());
  check_tx(tx != nullptr, "tx begin ok", fails);
  {
    std::ofstream f1(ws / "a.txt", std::ios::trunc); f1 << "DESTROYED";
    std::ofstream f3(ws / "evil.sh"); f3 << "rm -rf /";
    fs::remove(ws / "sub" / "b.txt", ec);
  }
  check_tx(bvm_tx_rollback(tx) == BVM_OK, "tx rollback ok", fails);
  bvm_tx_destroy(tx);
  check_tx(bvm_tx_manifest_sha256(ws.c_str(), h1) == BVM_OK, "manifest h1", fails);
  check_tx(bvm_ct_equal(h0, h1, 32) == 1, "bit-identical rollback verified", fails);
  check_tx(!fs::exists(ws / "evil.sh", ec), "created file removed on rollback", fails);

  // Subprocess sandbox: env scrubbing + timeout kill
  ::setenv("OPENAI_API_KEY", "sk-topsecret123", 1);
  ::setenv("AWS_SECRET_ACCESS_KEY", "awssecret999", 1);
  ::setenv("GITHUB_TOKEN", "ghp_secret999", 1);
  ::setenv("MY_CUSTOM_SECRET", "hidden", 1);
  ::setenv("BVM_SAFE_VAR", "visible", 1);
  const char* env_argv[] = {"/usr/bin/env", nullptr};
  bvm_sandbox_cfg_t cfg{ws.c_str(), 3000, 2, 1024 * 1024};
  char out_buf[8192]{};
  bvm_sandbox_result_t sres{};
  check_tx(bvm_sandbox_run(env_argv, &cfg, out_buf, sizeof(out_buf), &sres) == BVM_OK,
           "sandbox env run ok", fails);
  std::string env_out(out_buf);
  check_tx(env_out.find("OPENAI_API_KEY") == std::string::npos, "OPENAI_API_KEY scrubbed", fails);
  check_tx(env_out.find("AWS_SECRET_ACCESS_KEY") == std::string::npos, "AWS secret scrubbed", fails);
  check_tx(env_out.find("GITHUB_TOKEN") == std::string::npos, "GITHUB_TOKEN scrubbed", fails);
  check_tx(env_out.find("MY_CUSTOM_SECRET") == std::string::npos, "SECRET scrubbed", fails);
  check_tx(env_out.find("BVM_SAFE_VAR=visible") != std::string::npos, "safe var preserved", fails);

  const char* sleep_argv[] = {"/bin/sleep", "5", nullptr};
  bvm_sandbox_cfg_t tcfg{ws.c_str(), 150, 2, 1024 * 1024};
  check_tx(bvm_sandbox_run(sleep_argv, &tcfg, out_buf, sizeof(out_buf), &sres) == BVM_ERR_TIMEOUT &&
           sres.timed_out == 1, "sandbox timeout kill ok", fails);

  fs::remove_all(ws, ec);
  return fails;
}
