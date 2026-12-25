#include "bvm_abi.h"

extern "C" {

BVM_API const char* bvm_version(void) {
  return BVM_VERSION_STRING;
}

BVM_API uint32_t bvm_abi_version(void) {
  return BVM_ABI_VERSION;
}

BVM_API uint32_t bvm_platform_caps(void) {
  uint32_t caps = BVM_CAP_PTHREAD | BVM_CAP_POSIX_SETRLIMIT;
#if defined(__APPLE__)
  caps |= BVM_CAP_MACOS | BVM_CAP_APFS_CLONEFILE;
#elif defined(__linux__)
  caps |= BVM_CAP_LINUX;
#endif
#if defined(__aarch64__) || defined(__arm64__)
  caps |= BVM_CAP_ARM64;
#elif defined(__x86_64__) || defined(_M_X64)
  caps |= BVM_CAP_X86_64;
#endif
  return caps;
}

BVM_API const char* bvm_status_str(int32_t status) {
  switch (status) {
    case BVM_OK: return "OK";
    case BVM_ERR_INVALID_ARG: return "INVALID_ARG";
    case BVM_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
    case BVM_ERR_CRYPTO_FAIL: return "CRYPTO_FAIL";
    case BVM_ERR_AUTH_FAIL: return "AUTH_FAIL";
    case BVM_ERR_FUEL_EXHAUSTED: return "FUEL_EXHAUSTED";
    case BVM_ERR_BAD_BYTECODE: return "BAD_BYTECODE";
    case BVM_ERR_POLICY_DENY: return "POLICY_DENY";
    case BVM_ERR_REQUIRE_APPROVAL: return "REQUIRE_APPROVAL";
    case BVM_ERR_DOWNGRADE: return "DOWNGRADE";
    case BVM_ERR_CONFLICT: return "CONFLICT";
    case BVM_ERR_TAINT_VIOLATION: return "TAINT_VIOLATION";
    case BVM_ERR_INJECTION: return "INJECTION";
    case BVM_ERR_CAP_DENIED: return "CAP_DENIED";
    case BVM_ERR_QUORUM_FAIL: return "QUORUM_FAIL";
    case BVM_ERR_NOT_FOUND: return "NOT_FOUND";
    case BVM_ERR_KILL_EXFIL: return "KILL_EXFIL";
    case BVM_ERR_TX_FAIL: return "TX_FAIL";
    case BVM_ERR_PATH_JAIL: return "PATH_JAIL";
    case BVM_ERR_SANDBOX_FAIL: return "SANDBOX_FAIL";
    case BVM_ERR_TIMEOUT: return "TIMEOUT";
    case BVM_ERR_TAMPERED: return "TAMPERED";
    case BVM_ERR_RATE_LIMIT: return "RATE_LIMIT";
    case BVM_ERR_BUDGET_EXCEEDED: return "BUDGET_EXCEEDED";
    case BVM_ERR_LOOP_DETECTED: return "LOOP_DETECTED";
    case BVM_ERR_ANOMALY: return "ANOMALY";
    case BVM_ERR_LICENSE: return "LICENSE";
    case BVM_ERR_INTERNAL: return "INTERNAL";
    case BVM_ERR_SEALED: return "SEALED";
    case BVM_ERR_REVOKED: return "REVOKED";
    case BVM_ERR_TEMPORAL: return "TEMPORAL";
    case BVM_ERR_SCHEMA: return "SCHEMA";
    case BVM_ERR_SSRF: return "SSRF";
    case BVM_ERR_REPLAY_CONFLICT: return "REPLAY_CONFLICT";
    case BVM_ERR_POST_FAILED: return "POST_FAILED";
    default: return "UNKNOWN";
  }
}

}  // extern "C"
