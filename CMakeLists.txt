cmake_minimum_required(VERSION 3.16)
project(bastion_vm VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(BVM_WARN_FLAGS -Wall -Wextra -Werror -Wshadow -Wformat=2 -Wnull-dereference)

set(BVM_LIB_SRCS
  core/src/bvm_core.cpp
  core/src/tenant_isolation.cpp
  core/src/hitl_workflow.cpp
  core/src/license_engine.cpp
  core/src/hot_arena.cpp
  core/crypto/sha_hash.cpp
  core/crypto/aes256_gcm.cpp
  core/crypto/kms_envelope.cpp
  core/crypto/keccak_shake.cpp
  core/crypto/mlkem768.cpp
  core/crypto/mlkem_hybrid.cpp
  core/crypto/mldsa65.cpp
  core/crypto/zk_range_proof.cpp
  core/crypto/zk_set_member.cpp
  core/crypto/chacha20_poly1305.cpp
  core/crypto/ed25519.cpp
  core/crypto/ed25519_batch.cpp
  core/crypto/x25519.cpp
  core/crypto/shamir_gf256.cpp
  core/crypto/kms_keyring.cpp
  core/crypto/hsm_provider.cpp
  core/crypto/enclave_mem.cpp
  core/crypto/startup_post.cpp
  core/crypto/x509_pki.cpp
  core/crypto/x509_chain.cpp
  core/crypto/frost_ed25519.cpp
  core/crypto/capability_tokens.cpp
  core/crypto/quorum_multisig.cpp
  core/vm/policy_compiler.cpp
  core/vm/register_vm.cpp
  core/vm/fixed_decimal_vm.cpp
  core/vm/jit_compiler.cpp
  core/vm/bytecode_verifier.cpp
  core/vm/policy_bundle.cpp
  core/vm/policy_prover.cpp
  core/vm/temporal_ltl.cpp
  core/vm/policy_hierarchy.cpp
  core/vm/canary_rollout.cpp
  core/vm/smt_polytope.cpp
  core/vm/compliance_packs.cpp
  core/vm/shadow_replay.cpp
  core/ifc/taint_engine.cpp
  core/auth/identity_abac.cpp
  core/firewall/injection_guard.cpp
  core/firewall/multimodal_guard.cpp
  core/firewall/model_artifact_guard.cpp
  core/firewall/sql_ast_guard.cpp
  core/firewall/shell_ast_guard.cpp
  core/firewall/i18n_homoglyph.cpp
  core/firewall/mcp_rugpull_guard.cpp
  core/firewall/schema_linear_guard.cpp
  core/firewall/ssrf_egress.cpp
  core/firewall/canary_killswitch.cpp
  core/firewall/anomaly_guard.cpp
  core/wire/provider_parser.cpp
  core/wire/ws_firewall.cpp
  core/wire/h2_frame_codec.cpp
  core/wire/protobuf_codec.cpp
  core/wire/grpc_extproc.cpp
  core/pii/pii_scanner.cpp
  core/pii/encrypted_vault.cpp
  core/pii/stream_vault.cpp
  core/pii/dlp_classifier.cpp
  core/pii/deep_unpacker.cpp
  core/tx/cow_transaction.cpp
  core/tx/subprocess_sandbox.cpp
  core/ledger/audit_ledger.cpp
  core/ledger/merkle_consistency.cpp
  core/ledger/encrypted_wal.cpp
  core/ledger/siem_exporter.cpp
  core/ledger/flight_recorder.cpp
  core/ledger/continuous_auditor.cpp
  core/budget/circuit_breaker.cpp
  core/budget/idempotency_cache.cpp
  core/budget/signed_metering.cpp
  core/net/event_loop.cpp
  core/net/http_proxy.cpp
  core/net/ws_proxy_handler.cpp
  core/net/proxy_apex_api.cpp
  core/net/proxy_gold_routes.cpp
  core/net/sse_stream_proxy.cpp
  core/net/reactor_pool.cpp
  core/net/pq_noise_tunnel.cpp
  core/net/pq_tunnel_io.cpp
  core/net/tls13_engine.cpp
  core/net/cluster_gossip.cpp
  core/net/signed_raft.cpp
  core/net/shm_ring_ipc.cpp
)

add_library(bastion_vm SHARED ${BVM_LIB_SRCS})
target_include_directories(bastion_vm PUBLIC core/include PRIVATE core)
target_compile_options(bastion_vm PRIVATE ${BVM_WARN_FLAGS} -O3 -pthread)
target_link_options(bastion_vm PRIVATE -pthread)

add_executable(bastion-vm-cli core/cli/bastion_main.cpp)
set_target_properties(bastion-vm-cli PROPERTIES OUTPUT_NAME bastion-vm)
target_include_directories(bastion-vm-cli PRIVATE core/include core)
target_compile_options(bastion-vm-cli PRIVATE ${BVM_WARN_FLAGS} -O3 -pthread)
target_link_libraries(bastion-vm-cli PRIVATE bastion_vm)

add_executable(bastion-proxy core/cli/proxy_main.cpp)
target_include_directories(bastion-proxy PRIVATE core/include core)
target_compile_options(bastion-proxy PRIVATE ${BVM_WARN_FLAGS} -O3 -pthread)
target_link_libraries(bastion-proxy PRIVATE bastion_vm)

add_executable(test_c11_abi core/tests/test_c11_abi.c)
target_include_directories(test_c11_abi PRIVATE core/include)
target_compile_options(test_c11_abi PRIVATE -Wall -Wextra -Werror)
target_link_libraries(test_c11_abi PRIVATE bastion_vm)

add_executable(test_zero_malloc core/tests/test_zero_malloc.cpp)
target_include_directories(test_zero_malloc PRIVATE core/include core)
target_compile_options(test_zero_malloc PRIVATE ${BVM_WARN_FLAGS} -O3 -pthread)
target_link_libraries(test_zero_malloc PRIVATE bastion_vm)

add_executable(bench_runner core/bench/bench_runner.cpp)
target_include_directories(bench_runner PRIVATE core/include core)
target_compile_options(bench_runner PRIVATE ${BVM_WARN_FLAGS} -O3 -pthread)
target_link_libraries(bench_runner PRIVATE bastion_vm)

enable_testing()
add_test(NAME c11_abi COMMAND test_c11_abi)
add_test(NAME cli_self_test COMMAND bastion-vm-cli --self-test)
add_test(NAME proxy_version COMMAND bastion-proxy --version)
add_test(NAME zero_malloc COMMAND test_zero_malloc)
