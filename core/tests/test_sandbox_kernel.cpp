#include "bvm_sandbox.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <unistd.h>

namespace {

void check_sk(bool cond, const char* name, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[sandbox_kernel]: %s\n", name); ++fails; }
}

}  // namespace

int run_sandbox_kernel_tests() {
  int fails = 0;
  namespace fs = std::filesystem;
  const fs::path ws = fs::temp_directory_path() / ("bvm_sb_ws_" + std::to_string(::getpid()));
  const fs::path outside = fs::temp_directory_path() / ("bvm_sb_out_" + std::to_string(::getpid()) + ".txt");
  std::error_code ec;
  fs::remove_all(ws, ec);
  fs::remove(outside, ec);
  fs::create_directories(ws, ec);

  bvm_sandbox_kernel_cfg_t cfg{};
  cfg.workspace_dir = ws.c_str();
  cfg.timeout_ms = 3000;
  cfg.cpu_limit_sec = 2;
  cfg.fsize_limit_bytes = 1048576;
  cfg.nofile_limit = 64;
  cfg.nproc_limit = 0;
  cfg.deny_network = 1;
  cfg.deny_sensitive_reads = 1;
  cfg.enable_seatbelt = 1;

  char prof[2048]{};
  check_sk(bvm_sandbox_generate_seatbelt_profile(&cfg, prof, sizeof(prof)) == BVM_OK,
           "seatbelt profile generated", fails);
  check_sk(std::strstr(prof, "(deny network*)") != nullptr, "profile denies network", fails);

  // 1. Secret env scrub.
  ::setenv("OPENAI_API_KEY", "sk-kernel-test-secret", 1);
  const char* env_argv[] = {"/usr/bin/env", nullptr};
  char out[8192]{};
  bvm_sandbox_result_t res{};
  check_sk(bvm_sandbox_run_contained(env_argv, &cfg, out, sizeof(out), &res) == BVM_OK,
           "env run ok", fails);
  check_sk(std::strstr(out, "OPENAI_API_KEY") == nullptr, "secret env scrubbed", fails);

  // 2. Legitimate workspace write succeeds.
  const std::string ok_cmd = "echo ok > \"" + (ws / "ok.txt").string() + "\"";
  const char* ok_argv[] = {"/bin/sh", "-c", ok_cmd.c_str(), nullptr};
  check_sk(bvm_sandbox_run_contained(ok_argv, &cfg, out, sizeof(out), &res) == BVM_OK,
           "workspace write run ok", fails);
  check_sk(res.exit_code == 0 && fs::exists(ws / "ok.txt"), "workspace write succeeded", fails);

#if defined(__APPLE__)
  // 3. Outside-workspace write blocked by macOS Seatbelt kernel.
  if (::access("/usr/bin/sandbox-exec", X_OK) == 0) {
    const std::string bad_cmd = "(echo bad > \"" + outside.string() + "\") 2>/dev/null";
    const char* bad_argv[] = {"/bin/sh", "-c", bad_cmd.c_str(), nullptr};
    check_sk(bvm_sandbox_run_contained(bad_argv, &cfg, out, sizeof(out), &res) == BVM_OK,
             "outside write ran", fails);
    check_sk(res.exit_code != 0 && !fs::exists(outside), "outside write blocked by kernel", fails);

    // 4. Network outbound connect blocked by macOS Seatbelt kernel (EPERM).
    if (::access("/usr/bin/python3", X_OK) == 0) {
      const char* net_argv[] = {
        "/usr/bin/python3", "-c",
        "import errno,socket,sys\ntry:\n s=socket.socket()\n s.connect(('127.0.0.1',80))\n s.close()\n sys.exit(0)\nexcept OSError as e:\n sys.exit(42 if e.errno==errno.EPERM else 43)\n",
        nullptr
      };
      check_sk(bvm_sandbox_run_contained(net_argv, &cfg, out, sizeof(out), &res) == BVM_OK,
               "net probe ran", fails);
      check_sk(res.exit_code == 42, "network socket blocked by kernel", fails);
    }
  }
#elif defined(__linux__)
  // 3. Network socket blocked by Linux seccomp-bpf kernel filter (EPERM).
  if (::access("/usr/bin/python3", X_OK) == 0) {
    const char* net_argv[] = {
      "/usr/bin/python3", "-c",
      "import errno,socket,sys\ntry:\n s=socket.socket()\n s.close()\n sys.exit(0)\nexcept OSError as e:\n sys.exit(42 if e.errno==errno.EPERM else 43)\n",
      nullptr
    };
    check_sk(bvm_sandbox_run_contained(net_argv, &cfg, out, sizeof(out), &res) == BVM_OK,
             "linux seccomp net probe ran", fails);
    check_sk(res.exit_code == 42, "network socket blocked by seccomp-bpf", fails);
  }
#endif

  fs::remove_all(ws, ec);
  fs::remove(outside, ec);
  return fails;
}
