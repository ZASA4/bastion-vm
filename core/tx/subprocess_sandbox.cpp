#include "bvm_sandbox.h"

#include <cerrno>
#include <chrono>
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
  if (key.find("SECRET") != std::string::npos) return true;
  if (key.find("API_KEY") != std::string::npos) return true;
  if (key.find("PASSWORD") != std::string::npos) return true;
  return false;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_sandbox_run(const char* const argv[],
                                const bvm_sandbox_cfg_t* cfg,
                                char* stdout_buf,
                                size_t stdout_cap,
                                bvm_sandbox_result_t* out) {
  if (argv == nullptr || argv[0] == nullptr || out == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));

  // Build scrubbed environment in parent before fork (async-signal-safe child).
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
    ::close(pipe_fd[0]);
    ::close(pipe_fd[1]);
    return BVM_ERR_SANDBOX_FAIL;
  }
  if (pid == 0) {
    ::close(pipe_fd[0]);
    ::dup2(pipe_fd[1], STDOUT_FILENO);
    ::close(pipe_fd[1]);
    if (cfg != nullptr && cfg->cwd != nullptr) {
      if (::chdir(cfg->cwd) != 0) _exit(126);
    }
    if (cfg != nullptr && cfg->cpu_limit_sec > 0) {
      struct rlimit rl{cfg->cpu_limit_sec, cfg->cpu_limit_sec};
      ::setrlimit(RLIMIT_CPU, &rl);
    }
    if (cfg != nullptr && cfg->fsize_limit_bytes > 0) {
      struct rlimit rl{static_cast<rlim_t>(cfg->fsize_limit_bytes),
                       static_cast<rlim_t>(cfg->fsize_limit_bytes)};
      ::setrlimit(RLIMIT_FSIZE, &rl);
    }
    ::execve(argv[0], const_cast<char* const*>(argv), clean_envp.data());
    _exit(127);
  }

  ::close(pipe_fd[1]);
  const int flags = ::fcntl(pipe_fd[0], F_GETFL, 0);
  if (flags >= 0) ::fcntl(pipe_fd[0], F_SETFL, flags | O_NONBLOCK);

  const uint32_t timeout_ms = (cfg != nullptr && cfg->timeout_ms > 0) ? cfg->timeout_ms : 5000u;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  int status = 0;
  bool exited = false;
  bool timed_out = false;
  size_t total = 0;

  while (true) {
    char tmp[256]{};
    ssize_t r = ::read(pipe_fd[0], tmp, sizeof(tmp));
    if (r > 0) {
      if (stdout_buf != nullptr && total + 1 < stdout_cap) {
        size_t copy_n = static_cast<size_t>(r);
        if (total + copy_n >= stdout_cap) copy_n = stdout_cap - 1 - total;
        std::memcpy(stdout_buf + total, tmp, copy_n);
      }
      total += static_cast<size_t>(r);
      continue;
    }
    pid_t w = ::waitpid(pid, &status, WNOHANG);
    if (w == pid) {
      exited = true;
      break;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      ::kill(pid, SIGKILL);
      ::waitpid(pid, &status, 0);
      timed_out = true;
      break;
    }
    ::usleep(2000);
  }
  // Drain any remaining bytes after exit.
  while (true) {
    char tmp[256]{};
    ssize_t r = ::read(pipe_fd[0], tmp, sizeof(tmp));
    if (r <= 0) break;
    if (stdout_buf != nullptr && total + 1 < stdout_cap) {
      size_t copy_n = static_cast<size_t>(r);
      if (total + copy_n >= stdout_cap) copy_n = stdout_cap - 1 - total;
      std::memcpy(stdout_buf + total, tmp, copy_n);
    }
    total += static_cast<size_t>(r);
  }
  ::close(pipe_fd[0]);
  if (stdout_buf != nullptr && stdout_cap > 0) {
    const size_t term = total < stdout_cap ? total : stdout_cap - 1;
    stdout_buf[term] = '\0';
  }
  out->stdout_len = total;
  out->timed_out = timed_out ? 1u : 0u;
  if (timed_out) {
    out->exit_code = -1;
    return BVM_ERR_TIMEOUT;
  }
  if (exited && WIFEXITED(status)) out->exit_code = WEXITSTATUS(status);
  else out->exit_code = -1;
  return BVM_OK;
}

}  // extern "C"
