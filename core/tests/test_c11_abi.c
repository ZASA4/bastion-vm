#include "bastion_vm.h"

#include <stdio.h>
#include <string.h>

int main(void) {
  if (strcmp(bvm_version(), "1.0.0") != 0) {
    fprintf(stderr, "C11 ABI version mismatch: %s\n", bvm_version());
    return 1;
  }
  if (bvm_abi_version() != 1u) {
    fprintf(stderr, "C11 ABI number mismatch\n");
    return 1;
  }
  if ((bvm_platform_caps() & BVM_CAP_PTHREAD) == 0u) {
    fprintf(stderr, "C11 ABI missing pthread cap\n");
    return 1;
  }
  if (strcmp(bvm_status_str(BVM_OK), "OK") != 0 ||
      strcmp(bvm_status_str(BVM_ERR_SEALED), "SEALED") != 0 ||
      strcmp(bvm_status_str(BVM_ERR_SSRF), "SSRF") != 0 ||
      strcmp(bvm_status_str(BVM_ERR_REPLAY_CONFLICT), "REPLAY_CONFLICT") != 0 ||
      strcmp(bvm_status_str(BVM_ERR_POST_FAILED), "POST_FAILED") != 0) {
    fprintf(stderr, "C11 ABI status str mismatch\n");
    return 1;
  }
  uint8_t h3[32] = {0};
  if (bvm_sha3_256((const uint8_t*)"abc", 3u, h3) != BVM_OK) {
    fprintf(stderr, "C11 SHA3-256 check failed\n");
    return 1;
  }
  bvm_post_report_t prep;
  if (bvm_post_run(NULL, &prep) != BVM_OK || prep.passed != 1u) {
    fprintf(stderr, "C11 POST check failed\n");
    return 1;
  }
  bvm_dlp_result_t dlpr;
  if (bvm_dlp_classify("DROP TABLE t;", 13u, 4.5, &dlpr) != BVM_OK || !dlpr.blocked) {
    fprintf(stderr, "C11 DLP check failed\n");
    return 1;
  }
  bvm_ssrf_policy_t pol;
  bvm_ssrf_policy_init(&pol, 0);
  if (bvm_ssrf_check(&pol, "http://169.254.169.254/latest", 30u) != BVM_ERR_SSRF) {
    fprintf(stderr, "C11 SSRF check mismatch\n");
    return 1;
  }
  bvm_temporal_engine_t te;
  bvm_temporal_init(&te);
  uint8_t ikm[4] = {1, 2, 3, 4};
  uint8_t prk[32] = {0};
  if (bvm_hkdf_extract(NULL, 0u, ikm, sizeof(ikm), prk) != BVM_OK) {
    fprintf(stderr, "C11 HKDF check failed\n");
    return 1;
  }
  printf("test_c11_abi PASS (%s)\n", bvm_version());
  return 0;
}
