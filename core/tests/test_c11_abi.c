#include "bvm_abi.h"
#include "bvm_crypto.h"
#include "bvm_vm.h"
#include "bvm_bundle.h"
#include "bvm_prover.h"
#include "bvm_ifc.h"
#include "bvm_injection.h"
#include "bvm_caps.h"
#include "bvm_quorum.h"
#include "bvm_vault.h"
#include "bvm_canary.h"
#include "bvm_tx.h"
#include "bvm_sandbox.h"
#include "bvm_ledger.h"
#include "bvm_budget.h"
#include "bvm_anomaly.h"
#include "bvm_shadow.h"
#include "bvm_license.h"
#include "bvm_arena.h"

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
  if (strcmp(bvm_status_str(BVM_OK), "OK") != 0) {
    fprintf(stderr, "C11 ABI status str mismatch\n");
    return 1;
  }
  printf("test_c11_abi PASS (%s)\n", bvm_version());
  return 0;
}
