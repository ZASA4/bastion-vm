#ifndef BVM_ABI_H
#define BVM_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BVM_VERSION_MAJOR 1
#define BVM_VERSION_MINOR 0
#define BVM_VERSION_PATCH 0
#define BVM_VERSION_STRING "1.0.0"
#define BVM_ABI_VERSION 1u

#if defined(_WIN32)
  #define BVM_API __declspec(dllexport)
#else
  #define BVM_API __attribute__((visibility("default")))
#endif

typedef enum bvm_status {
  BVM_OK = 0,
  BVM_ERR_INVALID_ARG = -1,
  BVM_ERR_BUFFER_TOO_SMALL = -2,
  BVM_ERR_CRYPTO_FAIL = -3,
  BVM_ERR_AUTH_FAIL = -4,
  BVM_ERR_FUEL_EXHAUSTED = -5,
  BVM_ERR_BAD_BYTECODE = -6,
  BVM_ERR_POLICY_DENY = -7,
  BVM_ERR_REQUIRE_APPROVAL = -8,
  BVM_ERR_DOWNGRADE = -9,
  BVM_ERR_CONFLICT = -10,
  BVM_ERR_TAINT_VIOLATION = -11,
  BVM_ERR_INJECTION = -12,
  BVM_ERR_CAP_DENIED = -13,
  BVM_ERR_QUORUM_FAIL = -14,
  BVM_ERR_NOT_FOUND = -15,
  BVM_ERR_KILL_EXFIL = -16,
  BVM_ERR_TX_FAIL = -17,
  BVM_ERR_PATH_JAIL = -18,
  BVM_ERR_SANDBOX_FAIL = -19,
  BVM_ERR_TIMEOUT = -20,
  BVM_ERR_TAMPERED = -21,
  BVM_ERR_RATE_LIMIT = -22,
  BVM_ERR_BUDGET_EXCEEDED = -23,
  BVM_ERR_LOOP_DETECTED = -24,
  BVM_ERR_ANOMALY = -25,
  BVM_ERR_LICENSE = -26,
  BVM_ERR_INTERNAL = -27,
  BVM_ERR_SEALED = -28,
  BVM_ERR_REVOKED = -29,
  BVM_ERR_TEMPORAL = -30,
  BVM_ERR_SCHEMA = -31,
  BVM_ERR_SSRF = -32,
  BVM_ERR_REPLAY_CONFLICT = -33,
  BVM_ERR_POST_FAILED = -34,
  BVM_ERR_MCP_RUGPULL = -35,
  BVM_ERR_QUEUE_FULL = -36
} bvm_status_t;

enum bvm_platform_cap_flags {
  BVM_CAP_APFS_CLONEFILE = 1u << 0,
  BVM_CAP_POSIX_SETRLIMIT = 1u << 1,
  BVM_CAP_PTHREAD = 1u << 2,
  BVM_CAP_ARM64 = 1u << 3,
  BVM_CAP_X86_64 = 1u << 4,
  BVM_CAP_MACOS = 1u << 5,
  BVM_CAP_LINUX = 1u << 6
};

BVM_API const char* bvm_version(void);
BVM_API uint32_t bvm_abi_version(void);
BVM_API uint32_t bvm_platform_caps(void);
BVM_API const char* bvm_status_str(int32_t status);

#ifdef __cplusplus
}
#endif

#endif /* BVM_ABI_H */
