#include "bvm_sandbox.h"
#include "tx/linux_seccomp.hpp"

#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <string>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char** environ;

namespace {

bool is_scrubbed_env(const char* entry) {
  if (entry == nullptr) return true;
  const char* eq = std::strchr(entry, '=');
  if (eq == nullptr) return true;
  const std::string key(entry, static_cast<size_t>(eq - entry));
  static const char* const PREFIXES[] = {
    "OPENAI_", "ANTHROPIC_", "AWS_", "AZURE_", "GCP_", "GOOGLE_API_",
    "GITHUB_TOKEN", "GH_TOKEN", "HF_TOKEN", "SLACK_TOKEN", "STRIPE_",
    "DATABASE_URL", "PRIVATE_KEY"
  };
  for (const char* pref : PREFIXES) {
    if (key.rfind(pref, 0) == 0) return true;
  }
  return key.find("SECRET") != std::string::npos ||
         key.find("API_KEY") != std::string::npos ||
         key.find("PASSWORD") != std::string::npos;
}

std::string escape_sbpl(const std::string& p) {
  std::string out;
  out.reserve(p.size());
  for (char c : p) {
    if (c == '\\' || c == '"') out.push_back('\\');
    out.push_back(c);
  }
  return out;
}

std::string canonical_dir(const char* dir) {
  if (dir == nullptr || dir[0] == '\0') return "";
  char resolved[PATH_MAX]{};
  if (::realpath(dir, resolved) != nullptr) return std::string(resolved);
  return std::string(dir);
}

std::string build_seatbelt(const bvm_sandbox_kernel_cfg_t* cfg) {
  const std::string ws = escape_sbpl(canonical_dir(cfg->workspace_dir));
  const char* home = ::getenv("HOME");
  std::string p = "(version 1)\n(allow default)\n";
  if (cfg->deny_network) p += "(deny network*)\n";
  if (!ws.empty()) {
    p += "(deny file-write*)\n";
    p += "(allow file-write* (literal \"/dev/null\"))\n";
    p += "(allow file-write* (subpath \"" + ws + "\"))\n";
  }
  if (cfg->deny_sensitive_reads) {
    p += "(deny file-read* (literal \"/etc/shadow\"))\n";
    if (home != nullptr && home[0] != '\0') {
      const std::string h = escape_sbpl(home);
      p += "(deny file-read* (subpath \"" + h + "/.ssh\"))\n";
      p += "(deny file-read* (subpath \"" + h + "/.aws\"))\n";
    }
  }
  return p;
}

int32_t exec_with_limits(const char* const argv[],
                         const char* cwd,
                         uint32_t timeout_ms,
                         uint32_t cpu_limit_sec,
                         uint64_t fsize_limit_bytes,
                         uint32_t nofile_limit,
                         uint32_t nproc_limit,
                         uint8_t contained,
                         char* stdout_buf,
                         size_t stdout_cap,
                         bvm_sandbox_result_t* out) {
  std::vector<std::string> clean_env_store;
  if (environ != nullptr) {
    for (char** ep = environ; *ep != nullptr; ++ep) {
      if (!is_scrubbed_env(*ep)) clean_env_store.emplace_back(*ep);
    }
  }
  std::vector<char*> clean_envp;
  clean_envp.reserve(clean_env_store.size() + 1);
  for (auto& s : clean_env_store) clean_envp.push_back(s.data());
  clean_envp.push_back(nullptr);

  int pipe_fd[2]{-1, -1};
  if (::pipe(pipe_fd) != 0) return BVM_ERR_SANDBOX_FAIL;
  const pid_t pid = ::fork();
  if (pid < 0) {
    ::close(pipe_fd[0]); ::close(pipe_fd[1]);
    return BVM_ERR_SANDBOX_FAIL;
  }
  if (pid == 0) {
    ::close(pipe_fd[0]);
    ::dup2(pipe_fd[1], STDOUT_FILENO);
    ::close(pipe_fd[1]);
    if (cwd != nullptr && cwd[0] != '\0' && ::chdir(cwd) != 0) _exit(126);
    if (cpu_limit_sec > 0) {
      struct rlimit rl{cpu_limit_sec, cpu_limit_sec};
      ::setrlimit(RLIMIT_CPU, &rl);
    }
    if (fsize_limit_bytes > 0) {
      struct rlimit rl{static_cast<rlim_t>(fsize_limit_bytes), static_cast<rlim_t>(fsize_limit_bytes)};
      ::setrlimit(RLIMIT_FSIZE, &rl);
    }
    if (nofile_limit > 0) {
      struct rlimit rl{nofile_limit, nofile_limit};
      ::setrlimit(RLIMIT_NOFILE, &rl);
    }
#if defined(__linux__)
    if (nproc_limit > 0) {
      struct rlimit rl{nproc_limit, nproc_limit};
      ::setrlimit(RLIMIT_NPROC, &rl);
    }
    if (contained && bvm_seccomp::install_network_and_ptrace_filter() != 0) {
      _exit(125);
    }
#else
    (void)nproc_limit;
    (void)contained;
#endif
    ::execve(argv[0], const_cast<char* const*>(argv), clean_envp.data());
    _exit(127);
  }
  ::close(pipe_fd[1]);
  const int flags = ::fcntl(pipe_fd[0], F_GETFL, 0);
  if (flags >= 0) ::fcntl(pipe_fd[0], F_SETFL, flags | O_NONBLOCK);
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 5000u);
  int status = 0;
  bool exited = false, timed_out = false;
  size_t total = 0;
  auto drain = [&]() {
    for (;;) {
      char tmp[256]{};
      const ssize_t r = ::read(pipe_fd[0], tmp, sizeof(tmp));
      if (r <= 0) break;
      if (stdout_buf != nullptr && total + 1 < stdout_cap) {
        size_t cn = static_cast<size_t>(r);
        if (total + cn >= stdout_cap) cn = stdout_cap - 1 - total;
        std::memcpy(stdout_buf + total, tmp, cn);
      }
      total += static_cast<size_t>(r);
    }
  };
  for (;;) {
    drain();
    if (::waitpid(pid, &status, WNOHANG) == pid) { exited = true; break; }
    if (std::chrono::steady_clock::now() >= deadline) {
      ::kill(pid, SIGKILL);
      ::waitpid(pid, &status, 0);
      timed_out = true;
      break;
    }
    ::usleep(2000);
  }
  drain();
  ::close(pipe_fd[0]);
  if (stdout_buf != nullptr && stdout_cap > 0) stdout_buf[total < stdout_cap ? total : stdout_cap - 1] = '\0';
  out->stdout_len = total;
  out->timed_out = timed_out ? 1u : 0u;
  out->kernel_contained = contained;
  if (timed_out) { out->exit_code = -1; return BVM_ERR_TIMEOUT; }
  out->exit_code = (exited && WIFEXITED(status)) ? WEXITSTATUS(status) : -1;
  return BVM_OK;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_sandbox_generate_seatbelt_profile(
    const bvm_sandbox_kernel_cfg_t* cfg, char* out_profile, size_t out_cap) {
  if (cfg == nullptr || out_profile == nullptr || out_cap == 0) return BVM_ERR_INVALID_ARG;
  const std::string prof = build_seatbelt(cfg);
  if (prof.size() + 1 > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
  std::memcpy(out_profile, prof.data(), prof.size());
  out_profile[prof.size()] = '\0';
  return BVM_OK;
}

BVM_API int32_t bvm_sandbox_run(const char* const argv[], const bvm_sandbox_cfg_t* cfg,
                                char* stdout_buf, size_t stdout_cap, bvm_sandbox_result_t* out) {
  if (argv == nullptr || argv[0] == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  return exec_with_limits(argv, cfg ? cfg->cwd : nullptr, cfg ? cfg->timeout_ms : 5000u,
                          cfg ? cfg->cpu_limit_sec : 0, cfg ? cfg->fsize_limit_bytes : 0,
                          0, 0, 0, stdout_buf, stdout_cap, out);
}

BVM_API int32_t bvm_sandbox_run_contained(const char* const argv[],
                                          const bvm_sandbox_kernel_cfg_t* cfg,
                                          char* stdout_buf, size_t stdout_cap,
                                          bvm_sandbox_result_t* out) {
  if (argv == nullptr || argv[0] == nullptr || cfg == nullptr || out == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  std::memset(out, 0, sizeof(*out));
#if defined(__APPLE__)
  if (cfg->enable_seatbelt && ::access("/usr/bin/sandbox-exec", X_OK) == 0) {
    const std::string prof = build_seatbelt(cfg);
    std::vector<const char*> wrapped;
    wrapped.push_back("/usr/bin/sandbox-exec");
    wrapped.push_back("-p");
    wrapped.push_back(prof.c_str());
    for (size_t i = 0; argv[i] != nullptr; ++i) wrapped.push_back(argv[i]);
    wrapped.push_back(nullptr);
    return exec_with_limits(wrapped.data(), cfg->workspace_dir, cfg->timeout_ms,
                            cfg->cpu_limit_sec, cfg->fsize_limit_bytes,
                            cfg->nofile_limit, cfg->nproc_limit, 1u,
                            stdout_buf, stdout_cap, out);
  }
#endif
  return exec_with_limits(argv, cfg->workspace_dir, cfg->timeout_ms,
                          cfg->cpu_limit_sec, cfg->fsize_limit_bytes,
                          cfg->nofile_limit, cfg->nproc_limit, 1u,
                          stdout_buf, stdout_cap, out);
}

}  // extern "C"
