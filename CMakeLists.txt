cmake_minimum_required(VERSION 3.16)
project(bastion_vm VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(BVM_WARN_FLAGS -Wall -Wextra -Werror -Wshadow -Wformat=2 -Wnull-dereference)

set(BVM_LIB_SRCS
  core/src/bvm_core.cpp
  core/src/license_engine.cpp
  core/src/hot_arena.cpp
  core/crypto/sha_hash.cpp
  core/crypto/chacha20_poly1305.cpp
  core/crypto/ed25519.cpp
  core/crypto/capability_tokens.cpp
  core/crypto/quorum_multisig.cpp
  core/vm/policy_compiler.cpp
  core/vm/register_vm.cpp
  core/vm/policy_bundle.cpp
  core/vm/policy_prover.cpp
  core/vm/shadow_replay.cpp
  core/ifc/taint_engine.cpp
  core/firewall/injection_guard.cpp
  core/firewall/canary_killswitch.cpp
  core/firewall/anomaly_guard.cpp
  core/pii/pii_scanner.cpp
  core/pii/encrypted_vault.cpp
  core/tx/cow_transaction.cpp
  core/tx/subprocess_sandbox.cpp
  core/ledger/audit_ledger.cpp
  core/budget/circuit_breaker.cpp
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

add_executable(test_c11_abi core/tests/test_c11_abi.c)
target_include_directories(test_c11_abi PRIVATE core/include)
target_compile_options(test_c11_abi PRIVATE -Wall -Wextra -Werror)
target_link_libraries(test_c11_abi PRIVATE bastion_vm)

add_executable(test_zero_malloc core/tests/test_zero_malloc.cpp)
target_include_directories(test_zero_malloc PRIVATE core/include core)
target_compile_options(test_zero_malloc PRIVATE ${BVM_WARN_FLAGS} -O3 -pthread)
target_link_libraries(test_zero_malloc PRIVATE bastion_vm)

enable_testing()
add_test(NAME c11_abi COMMAND test_c11_abi)
add_test(NAME cli_self_test COMMAND bastion-vm-cli --self-test)
add_test(NAME zero_malloc COMMAND test_zero_malloc)
