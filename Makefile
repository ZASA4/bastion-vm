.PHONY: all release san_mem san_thread clean test_c11

UNAME_S := $(shell uname -s)
CXX := c++
CC := cc

COMMON_WARN := -Wall -Wextra -Werror -Wshadow -Wformat=2 -Wnull-dereference
CXXFLAGS_BASE := -std=c++20 $(COMMON_WARN) -pthread -Icore/include -Icore
CFLAGS_C11 := -std=c11 -Wall -Wextra -Werror -Icore/include

ifeq ($(UNAME_S),Darwin)
  LIB_EXT := dylib
  SHLIB_FLAGS := -dynamiclib -Wl,-install_name,@rpath/libbastion_vm.dylib
  ASAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g
  TSAN_FLAGS := -fsanitize=thread -fno-omit-frame-pointer -O1 -g
  ifeq ($(shell uname -m),arm64)
    CXXFLAGS_BASE += -march=armv8-a+crypto
  endif
else
  LIB_EXT := so
  SHLIB_FLAGS := -shared -Wl,-soname,libbastion_vm.so
  ASAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g
  TSAN_FLAGS := -fsanitize=thread -fno-omit-frame-pointer -O1 -g
endif

BUILD_DIR := build
LIB_SRCS := core/src/bvm_core.cpp \
  core/src/tenant_isolation.cpp \
  core/src/hitl_workflow.cpp \
  core/crypto/sha_hash.cpp \
  core/crypto/aes256_gcm.cpp \
  core/crypto/kms_envelope.cpp \
  core/crypto/keccak_shake.cpp \
  core/crypto/mlkem768.cpp \
  core/crypto/mlkem_hybrid.cpp \
  core/crypto/mldsa65.cpp \
  core/crypto/zk_range_proof.cpp \
  core/crypto/zk_set_member.cpp \
  core/crypto/chacha20_poly1305.cpp \
  core/crypto/ed25519.cpp \
  core/crypto/ed25519_batch.cpp \
  core/crypto/x25519.cpp \
  core/crypto/shamir_gf256.cpp \
  core/crypto/kms_keyring.cpp \
  core/crypto/hsm_provider.cpp \
  core/crypto/enclave_mem.cpp \
  core/crypto/startup_post.cpp \
  core/crypto/x509_pki.cpp \
  core/crypto/x509_chain.cpp \
  core/crypto/frost_ed25519.cpp \
  core/vm/policy_compiler.cpp \
  core/vm/register_vm.cpp \
  core/vm/fixed_decimal_vm.cpp \
  core/vm/jit_compiler.cpp \
  core/vm/bytecode_verifier.cpp \
  core/vm/policy_bundle.cpp \
  core/vm/policy_prover.cpp \
  core/vm/temporal_ltl.cpp \
  core/vm/policy_hierarchy.cpp \
  core/vm/canary_rollout.cpp \
  core/vm/smt_polytope.cpp \
  core/vm/compliance_packs.cpp \
  core/ifc/taint_engine.cpp \
  core/auth/identity_abac.cpp \
  core/firewall/injection_guard.cpp \
  core/firewall/multimodal_guard.cpp \
  core/firewall/model_artifact_guard.cpp \
  core/firewall/sql_ast_guard.cpp \
  core/firewall/shell_ast_guard.cpp \
  core/firewall/i18n_homoglyph.cpp \
  core/firewall/mcp_rugpull_guard.cpp \
  core/firewall/schema_linear_guard.cpp \
  core/firewall/ssrf_egress.cpp \
  core/wire/provider_parser.cpp \
  core/wire/ws_firewall.cpp \
  core/wire/h2_frame_codec.cpp \
  core/wire/protobuf_codec.cpp \
  core/wire/grpc_extproc.cpp \
  core/crypto/capability_tokens.cpp \
  core/crypto/quorum_multisig.cpp \
  core/pii/pii_scanner.cpp \
  core/pii/encrypted_vault.cpp \
  core/pii/stream_vault.cpp \
  core/pii/dlp_classifier.cpp \
  core/pii/deep_unpacker.cpp \
  core/firewall/canary_killswitch.cpp \
  core/tx/cow_transaction.cpp \
  core/tx/subprocess_sandbox.cpp \
  core/ledger/audit_ledger.cpp \
  core/ledger/merkle_consistency.cpp \
  core/ledger/encrypted_wal.cpp \
  core/ledger/siem_exporter.cpp \
  core/ledger/flight_recorder.cpp \
  core/ledger/continuous_auditor.cpp \
  core/budget/circuit_breaker.cpp \
  core/budget/idempotency_cache.cpp \
  core/budget/signed_metering.cpp \
  core/net/event_loop.cpp \
  core/net/http_proxy.cpp \
  core/net/ws_proxy_handler.cpp \
  core/net/proxy_apex_api.cpp \
  core/net/proxy_gold_routes.cpp \
  core/net/sse_stream_proxy.cpp \
  core/net/reactor_pool.cpp \
  core/net/pq_noise_tunnel.cpp \
  core/net/pq_tunnel_io.cpp \
  core/net/tls13_engine.cpp \
  core/net/cluster_gossip.cpp \
  core/net/signed_raft.cpp \
  core/net/shm_ring_ipc.cpp \
  core/firewall/anomaly_guard.cpp \
  core/vm/shadow_replay.cpp \
  core/src/license_engine.cpp \
  core/src/hot_arena.cpp
TEST_SRCS := core/tests/test_main.cpp \
  core/tests/test_crypto.cpp \
  core/tests/test_frost.cpp \
  core/tests/test_aes_gcm.cpp \
  core/tests/test_pqc.cpp \
  core/tests/test_mldsa.cpp \
  core/tests/test_zk_proof.cpp \
  core/tests/test_tunnel.cpp \
  core/tests/test_tls13.cpp \
  core/tests/test_x509.cpp \
  core/tests/test_post.cpp \
  core/tests/test_cluster.cpp \
  core/tests/test_raft.cpp \
  core/tests/test_dst_chaos.cpp \
  core/tests/test_shm_ipc.cpp \
  core/tests/test_rollout.cpp \
  core/tests/test_smt_prover.cpp \
  core/tests/test_packs.cpp \
  core/tests/test_vm.cpp \
  core/tests/test_jit_vm.cpp \
  core/tests/test_static_verify.cpp \
  core/tests/test_bundle.cpp \
  core/tests/test_prover.cpp \
  core/tests/test_ifc.cpp \
  core/tests/test_auth.cpp \
  core/tests/test_injection.cpp \
  core/tests/test_multimodal.cpp \
  core/tests/test_model_guard.cpp \
  core/tests/test_ast_guard.cpp \
  core/tests/test_i18n_deep.cpp \
  core/tests/test_mcp_pin.cpp \
  core/tests/test_phase4_integration.cpp \
  core/tests/test_caps.cpp \
  core/tests/test_quorum.cpp \
  core/tests/test_vault.cpp \
  core/tests/test_stream_vault.cpp \
  core/tests/test_kms.cpp \
  core/tests/test_hsm.cpp \
  core/tests/test_enclave_mem.cpp \
  core/tests/test_canary.cpp \
  core/tests/test_tx.cpp \
  core/tests/test_ledger.cpp \
  core/tests/test_wal.cpp \
  core/tests/test_temporal.cpp \
  core/tests/test_hierarchy.cpp \
  core/tests/test_schema.cpp \
  core/tests/test_ssrf.cpp \
  core/tests/test_sandbox_kernel.cpp \
  core/tests/test_wire.cpp \
  core/tests/test_ws_h2.cpp \
  core/tests/test_grpc.cpp \
  core/tests/test_cache.cpp \
  core/tests/test_net_proxy.cpp \
  core/tests/test_proxy_load.cpp \
  core/tests/test_sse_keepalive.cpp \
  core/tests/test_proxy_apex.cpp \
  core/tests/test_proxy_gold.cpp \
  core/tests/test_dlp.cpp \
  core/tests/test_siem.cpp \
  core/tests/test_forensics.cpp \
  core/tests/test_tenant.cpp \
  core/tests/test_hitl.cpp \
  core/tests/test_metering.cpp \
  core/tests/test_phase5_integration.cpp \
  core/tests/test_cpp_sdk.cpp \
  core/tests/test_auditor.cpp \
  core/tests/test_budget.cpp \
  core/tests/test_anomaly.cpp \
  core/tests/test_shadow.cpp \
  core/tests/test_license.cpp \
  core/tests/test_diff_fuzz.cpp \
  core/tests/test_evo_fuzz.cpp \
  core/tests/test_soak.cpp

REL_LIB := $(BUILD_DIR)/libbastion_vm.$(LIB_EXT)
REL_TEST := $(BUILD_DIR)/test_suite
ZERO_MALLOC_TEST := $(BUILD_DIR)/test_zero_malloc
DUDECT_TEST := $(BUILD_DIR)/test_dudect
CLI_BIN := $(BUILD_DIR)/bastion-vm
PROXY_BIN := $(BUILD_DIR)/bastion-proxy
BENCH_BIN := $(BUILD_DIR)/bench_runner
C11_TEST := $(BUILD_DIR)/test_c11_abi
ASAN_TEST := $(BUILD_DIR)/test_suite_asan
TSAN_TEST := $(BUILD_DIR)/test_suite_tsan

all: release

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

release: $(REL_LIB) $(REL_TEST) $(C11_TEST) $(ZERO_MALLOC_TEST) $(DUDECT_TEST) $(CLI_BIN) $(PROXY_BIN) $(BENCH_BIN)

$(BENCH_BIN): core/bench/bench_runner.cpp core/bench/bench_json.hpp core/bench/bench_phase2.hpp core/bench/bench_phase3.hpp core/bench/bench_phase4.hpp core/bench/bench_phase8.hpp $(REL_LIB) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_BASE) -O3 core/bench/bench_runner.cpp -L$(BUILD_DIR) -lbastion_vm -Wl,-rpath,@loader_path -Wl,-rpath,'$$ORIGIN' -o $@

$(CLI_BIN): core/cli/bastion_main.cpp core/cli/cli_cmds.hpp core/cli/cli_cmds_apex.hpp core/cli/cli_cmds_gold.hpp $(REL_LIB) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_BASE) -O3 core/cli/bastion_main.cpp -L$(BUILD_DIR) -lbastion_vm -Wl,-rpath,@loader_path -Wl,-rpath,'$$ORIGIN' -o $@

$(PROXY_BIN): core/cli/proxy_main.cpp $(REL_LIB) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_BASE) -O3 core/cli/proxy_main.cpp -L$(BUILD_DIR) -lbastion_vm -Wl,-rpath,@loader_path -Wl,-rpath,'$$ORIGIN' -o $@

$(ZERO_MALLOC_TEST): core/tests/test_zero_malloc.cpp $(REL_LIB) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_BASE) -O3 core/tests/test_zero_malloc.cpp -L$(BUILD_DIR) -lbastion_vm -Wl,-rpath,@loader_path -Wl,-rpath,'$$ORIGIN' -o $@

$(DUDECT_TEST): core/tests/test_dudect_timing.cpp $(REL_LIB) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_BASE) -O3 core/tests/test_dudect_timing.cpp -L$(BUILD_DIR) -lbastion_vm -Wl,-rpath,@loader_path -Wl,-rpath,'$$ORIGIN' -o $@

HDRS := $(wildcard core/include/*.h) $(wildcard core/crypto/*.hpp) $(wildcard core/firewall/*.hpp) $(wildcard core/pii/*.hpp) $(wildcard core/ledger/*.hpp) $(wildcard core/net/*.hpp) $(wildcard core/tests/*.hpp) $(wildcard core/bench/*.hpp)

$(REL_LIB): $(LIB_SRCS) $(HDRS) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_BASE) -O3 -fPIC $(SHLIB_FLAGS) $(LIB_SRCS) -o $@

$(REL_TEST): $(TEST_SRCS) $(REL_LIB) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_BASE) -O3 $(TEST_SRCS) -L$(BUILD_DIR) -lbastion_vm -Wl,-rpath,@loader_path -Wl,-rpath,'$$ORIGIN' -o $@

$(C11_TEST): core/tests/test_c11_abi.c $(REL_LIB) | $(BUILD_DIR)
	$(CC) $(CFLAGS_C11) core/tests/test_c11_abi.c -L$(BUILD_DIR) -lbastion_vm -Wl,-rpath,@loader_path -Wl,-rpath,'$$ORIGIN' -o $@

test_c11: $(C11_TEST)

san_mem: $(LIB_SRCS) $(TEST_SRCS) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_BASE) $(ASAN_FLAGS) $(LIB_SRCS) $(TEST_SRCS) -o $(ASAN_TEST)

san_thread: $(LIB_SRCS) $(TEST_SRCS) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_BASE) $(TSAN_FLAGS) $(LIB_SRCS) $(TEST_SRCS) -o $(TSAN_TEST)

clean:
	rm -rf $(BUILD_DIR)
