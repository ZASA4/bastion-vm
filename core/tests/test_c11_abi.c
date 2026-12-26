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
  uint8_t akey[32] = {1}, aiv[12] = {2}, apt[8] = "c11-gcm", act[8] = {0}, atag[16] = {0};
  if (bvm_aes256_gcm_encrypt(akey, aiv, NULL, 0u, apt, 7u, act, atag) != BVM_OK) {
    fprintf(stderr, "C11 AES-256-GCM check failed\n");
    return 1;
  }
  bvm_decimal_t d1, d2, d3;
  if (bvm_dec_parse("0.1", 3u, &d1) != BVM_OK || bvm_dec_parse("0.2", 3u, &d2) != BVM_OK ||
      bvm_dec_add(&d1, &d2, &d3) != BVM_OK) {
    fprintf(stderr, "C11 decimal check failed\n");
    return 1;
  }
  bvm_ast_result_t ast;
  if (bvm_sql_ast_check("DR/**/OP TABLE x", 16u, &ast) != BVM_OK || !ast.blocked) {
    fprintf(stderr, "C11 SQL AST check failed\n");
    return 1;
  }
  bvm_i18n_result_t ir;
  if (bvm_i18n_scan("hello", 5u, &ir) != BVM_OK || ir.blocked) {
    fprintf(stderr, "C11 i18n check failed\n");
    return 1;
  }
  bvm_smt_min_report_t mr;
  if (bvm_pack_verify_conflict_free(BVM_PACK_PCI_DSS_4, &mr) != BVM_OK || mr.redundant_count != 0u) {
    fprintf(stderr, "C11 pack check failed\n");
    return 1;
  }
  bvm_shm_ring_t* ring = bvm_shm_ring_create(4u);
  if (ring == NULL) {
    fprintf(stderr, "C11 SHM ring check failed\n");
    return 1;
  }
  bvm_shm_ring_destroy(ring);
  printf("test_c11_abi PASS (%s)\n", bvm_version());
  return 0;
}
