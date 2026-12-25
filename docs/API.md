# `bastion-vm` v1.0.0 — API & Integration Reference

## 1. Pure-C11 Native ABI (`core/include/bastion_vm.h`)
All public headers compile cleanly with `cc -std=c11 -Wall -Wextra -Werror`.

| Header | Primary Symbols |
| --- | --- |
| `bvm_abi.h` | `bvm_version()`, `bvm_abi_version()`, `bvm_platform_caps()`, `bvm_status_str()` |
| `bvm_crypto.h` | `bvm_sha256`, `bvm_sha512`, `bvm_hmac_sha256`, `bvm_aead_encrypt/decrypt`, `bvm_ed25519_keypair/sign/verify`, `bvm_secure_zero`, `bvm_ct_equal` |
| `bvm_vm.h` | `bvm_compile`, `bvm_validate_program`, `bvm_exec` |
| `bvm_bundle.h` | `bvm_bundle_sign`, `bvm_bundle_verify`, `bvm_bundle_store_create/destroy`, `bvm_bundle_hot_reload`, `bvm_bundle_store_exec` |
| `bvm_prover.h` | `bvm_prover_analyze_dsl`, `bvm_prover_diff_dsl` |
| `bvm_ifc.h` | `bvm_ifc_create/destroy`, `bvm_ifc_label_node`, `bvm_ifc_add_edge`, `bvm_ifc_declassify`, `bvm_ifc_check_sink` |
| `bvm_injection.h` | `bvm_injection_scan` |
| `bvm_caps.h` | `bvm_cap_mint`, `bvm_cap_attenuate`, `bvm_cap_verify` |
| `bvm_quorum.h` | `bvm_quorum_digest`, `bvm_quorum_sign`, `bvm_quorum_verify` |
| `bvm_vault.h` | `bvm_pii_scan`, `bvm_pii_luhn_valid`, `bvm_pii_iban_valid`, `bvm_vault_create/destroy/redact/restore` |
| `bvm_canary.h` | `bvm_canary_create/destroy`, `bvm_canary_token_visible/zw`, `bvm_canary_scan_outbound`, `bvm_canary_is_killed/reset_kill` |
| `bvm_tx.h` | `bvm_tx_check_path`, `bvm_tx_manifest_sha256`, `bvm_tx_begin/commit/rollback/destroy` |
| `bvm_sandbox.h` | `bvm_sandbox_run` |
| `bvm_ledger.h` | `bvm_ledger_create/destroy/append/get_entry/get_receipt/prove_verdict/verify_proof/verify_receipt/verify_all` |
| `bvm_budget.h` | `bvm_budget_create/destroy/configure_tenant/check_and_charge/get_spend`, `bvm_route_complexity` |
| `bvm_anomaly.h` | `bvm_anomaly_create/destroy/observe` |
| `bvm_shadow.h` | `bvm_shadow_create/destroy/eval/get_stats/replay_ledger` |
| `bvm_license.h` | `bvm_license_sign`, `bvm_license_verify`, `bvm_license_tier_allows_tenants` |
| `bvm_arena.h` | `bvm_arena_init/alloc/reset/used` |

## 2. Native C++20 CLI (`build/bastion-vm`)
```bash
./build/bastion-vm --version
./build/bastion-vm --self-test
./build/bastion-vm --eval-policy policy.dsl read dev /workspace/a.cpp 10 0
./build/bastion-vm --diff-policy policy_a.dsl policy_b.dsl
./build/bastion-vm --verify-ledger
./build/bastion-vm --verify-license
```

## 3. Python Runtime CLI (`python3 -m bastion_vm.cli`)
```bash
PYTHONPATH=runtime python3 -m bastion_vm.cli --serve --host 127.0.0.1 --port 8080 --upstream https://api.openai.com/v1/chat/completions
PYTHONPATH=runtime python3 -m bastion_vm.cli --mcp-stdio
PYTHONPATH=runtime python3 -m bastion_vm.cli --compliance-report
PYTHONPATH=runtime python3 -m bastion_vm.cli --self-test
```

## 4. HTTP Proxy & Control Plane Endpoints
When `BASTION_API_KEY` is set, all `POST` endpoints require `Authorization: Bearer <key>`. Bodies are capped at `2 MiB` (`413`) and must use `Content-Type: application/json` (`415`).

| Method & Path | Purpose |
| --- | --- |
| `GET /health` | Liveness, `version`, active `policy_version`, `ledger_entries`, `signer_pk` |
| `GET /ui` | Zero-dependency dark industrial control plane dashboard |
| `GET /metrics` | Prometheus text exposition (`bastion_vm_*` counters & gauges) |
| `GET /v1/compliance/report` | SOC2 / HIPAA / EU AI Act audit JSON (`?format=html` for HTML) |
| `POST /v1/chat/completions` | Drop-in OpenAI/Anthropic/Ollama proxy (JSON & SSE) returning `X-Bastion-Receipt` and `X-Bastion-Merkle-Root` |
| `POST /v1/verify` | Direct policy evaluation (`tool`, `role`, `path`, `amount`, `taint_level`) |
| `POST /v1/policy/diff` | Formal policy-diff proof (`policy_a`, `policy_b`) |
| `POST /v1/policy/reload` | Signed hot-reload (`dsl`, `version`, `tenant`, optional `sk_hex`) |
| `POST /v1/quorum/approve` | Verify `M-of-N` Ed25519 quorum signatures (`action`, `nonce`, `threshold_m`, `pks`, `sks`) |
| `POST /v1/ledger/prove` | Selective-disclosure Merkle inclusion proof for entry `index` |

## 5. JSON-RPC 2.0 MCP Firewall (`runtime/bastion_vm/mcp_firewall.py`)
`MCPFirewall.handle_jsonrpc(msg, cap_token=..., quorum_bundle=..., mutate_workspace=..., src_taint_label=...)` enforces:
1. `BastionCaps` delegation caveats (`-32001`).
2. Prompt-injection scan on tool arguments (`-32002`).
3. Anomaly observation & Policy VM check (`-32004`), pausing for `M-of-N` quorum (`-32003`) when `REQUIRE_APPROVAL`.
4. Transactional CoW workspace snapshot with automatic bit-identical rollback on IFC taint violations (`-32005`) or sandbox failures (`-32006`).
5. Signed Ed25519 Merkle receipt on every allow and deny decision.
