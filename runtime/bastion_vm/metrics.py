"""Prometheus text exposition exporter for bastion-vm."""


def render_prometheus(state) -> str:
    sh = state.shadow.stats()
    with state.lock:
        c = dict(state.counters)
        usd_saved = state.usd_saved
    lines = [
        "# HELP bastion_vm_requests_total Total evaluated requests.",
        "# TYPE bastion_vm_requests_total counter",
        f'bastion_vm_requests_total {c.get("requests", 0)}',
        "# HELP bastion_vm_blocked_injection_total Prompt injections blocked.",
        "# TYPE bastion_vm_blocked_injection_total counter",
        f'bastion_vm_blocked_injection_total {c.get("blocked_injection", 0)}',
        "# HELP bastion_vm_canary_kills_total Canary exfiltration kill-switch trips.",
        "# TYPE bastion_vm_canary_kills_total counter",
        f'bastion_vm_canary_kills_total {c.get("canary_kills", 0)}',
        "# HELP bastion_vm_redacted_secrets_total PII/secrets redacted by AEAD vault.",
        "# TYPE bastion_vm_redacted_secrets_total counter",
        f'bastion_vm_redacted_secrets_total {c.get("redacted_secrets", 0)}',
        "# HELP bastion_vm_anomaly_alerts_total EWMA z-score anomaly alerts.",
        "# TYPE bastion_vm_anomaly_alerts_total counter",
        f'bastion_vm_anomaly_alerts_total {c.get("anomaly_alerts", 0)}',
        "# HELP bastion_vm_budget_blocks_total Budget and rate-limit blocks.",
        "# TYPE bastion_vm_budget_blocks_total counter",
        f'bastion_vm_budget_blocks_total {c.get("budget_blocks", 0)}',
        "# HELP bastion_vm_cow_rollbacks_total Atomic CoW workspace rollbacks.",
        "# TYPE bastion_vm_cow_rollbacks_total counter",
        f'bastion_vm_cow_rollbacks_total {c.get("cow_rollbacks", 0)}',
        "# HELP bastion_vm_shadow_would_block_total Shadow policy divergences (would block).",
        "# TYPE bastion_vm_shadow_would_block_total counter",
        f'bastion_vm_shadow_would_block_total {sh["would_block"]}',
        "# HELP bastion_vm_policy_version Active signed policy bundle version.",
        "# TYPE bastion_vm_policy_version gauge",
        f'bastion_vm_policy_version {state.bundle.active_version()}',
        "# HELP bastion_vm_ledger_entries Total Merkle audit ledger entries.",
        "# TYPE bastion_vm_ledger_entries gauge",
        f'bastion_vm_ledger_entries {state.ledger.count()}',
        "# HELP bastion_vm_usd_saved Estimated USD saved by circuit breaker and local routing.",
        "# TYPE bastion_vm_usd_saved gauge",
        f'bastion_vm_usd_saved {usd_saved:.4f}',
    ]
    return "\n".join(lines) + "\n"
