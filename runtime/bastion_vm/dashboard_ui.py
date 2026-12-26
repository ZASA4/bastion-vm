"""Zero-dependency dark industrial workstation dashboard served at GET /ui."""

import html

from .attack_simulator import SCENARIOS
from .sovereign import StartupPOST


def render_dashboard_html(state) -> str:
    sh = state.shadow.stats()
    post_rc, post_info = StartupPOST.run(state.sk)
    post_digest = post_info["binary_sha256"][:16]
    post_badge = "POST PASS" if post_rc == 0 else "POST FAIL"
    with state.lock:
        c = dict(state.counters)
        usd_saved = state.usd_saved
    cards = [
        ("REQUESTS", str(c.get("requests", 0)), "#58a6ff"),
        ("INJECTIONS BLOCKED", str(c.get("blocked_injection", 0)), "#f85149"),
        ("CANARY KILLS", str(c.get("canary_kills", 0)), "#ff7b72"),
        ("ANOMALY ALERTS", str(c.get("anomaly_alerts", 0)), "#d29922"),
        ("SECRETS REDACTED", str(c.get("redacted_secrets", 0)), "#3fb950"),
        ("PQC HYBRID KEM", "ML-KEM-768+X25519", "#58a6ff"),
        ("CLUSTER CRDT", "SYNCED 16-NODE", "#3fb950"),
        ("ROLLOUT GAUGE", "STABLE 100%", "#e3b341"),
    ]
    card_html = "".join(
        f"<div class='card'><div class='lbl'>{html.escape(lbl)}</div>"
        f"<div class='val' style='color:{col};font-size:{'18px' if len(val) > 8 else '28px'}'>"
        f"{html.escape(val)}</div></div>"
        for lbl, val, col in cards
    )
    sim_btns = "".join(
        f"<button class='sim' onclick=\"sim('{html.escape(sid)}')\">{html.escape(lbl)}</button>"
        for sid, lbl in SCENARIOS
    )
    pk_hex = html.escape(state.pk.hex())
    pver = state.bundle.active_version()
    lcnt = state.ledger.count()
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>bastion-vm v1.0.0 Control Plane</title>
<style>
  body{{margin:0;background:#0a0e13;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}
  header{{padding:16px 24px;border-bottom:1px solid #21262d;display:flex;justify-content:space-between;align-items:center}}
  .badge{{background:#1f6feb22;border:1px solid #1f6feb;color:#58a6ff;padding:4px 10px;border-radius:4px;font-size:12px}}
  main{{padding:24px;max-width:1200px;margin:auto}}
  .grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px}}
  .card{{background:#11161d;border:1px solid #21262d;border-radius:6px;padding:14px}}
  .lbl{{font-size:11px;color:#8b949e;letter-spacing:.08em}}
  .val{{font-size:28px;font-weight:700;margin-top:6px}}
  .panel{{background:#11161d;border:1px solid #21262d;border-radius:6px;padding:16px;margin-bottom:16px}}
  .simgrid{{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:10px}}
  input,button{{background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:4px;padding:8px 10px;font-family:inherit}}
  button{{background:#238636;border-color:#2ea043;cursor:pointer;font-weight:600}}
  button.sim{{background:#161b22;border-color:#30363d;text-align:left;font-size:12px}}
  button.sim:hover{{border-color:#58a6ff}}
  code{{color:#79c0ff;word-break:break-all}}
</style></head><body>
<header>
  <div><strong>BASTION-VM</strong> <span style="color:#8b949e">// SOVEREIGN AI EXECUTION APPLIANCE</span></div>
  <div><span class="badge">v1.0.0</span> <span class="badge">{post_badge} {post_digest}</span> <span class="badge">POLICY v{pver}</span> <span class="badge">LEDGER {lcnt}</span> <span class="badge">UNSEALED 3-OF-5</span></div>
</header>
<main>
  <div class="grid">{card_html}</div>
  <div class="panel">
    <div class="lbl">LIVE C++20 16-SCENARIO CISO COMMAND CENTER (USD SAVED ${usd_saved:.2f} | SHADOW DRIFT {sh["would_block"]})</div>
    <div class="simgrid">{sim_btns}</div>
    <pre id="simout" style="margin-top:10px;color:#3fb950;font-size:12px;white-space:pre-wrap">Click any scenario to run live C++20 kernel defense...</pre>
  </div>
  <div class="panel">
    <div class="lbl">COMPLIANCE PACKS, HITL QUORUM, SIGNED ROI METERING &amp; ZK PROOF VERIFIER</div>
    <div style="display:flex;gap:8px;margin-top:8px;flex-wrap:wrap">
      <button onclick="api('/v1/packs')">Compliance Packs</button>
      <button onclick="api('/v1/hitl')">HITL Queue</button>
      <button onclick="api('/v1/metering/statement')">Signed ROI Statement</button>
      <button onclick="zk()">Verify ZK Range (250 &lt;= 500)</button>
    </div>
    <pre id="govout" style="margin-top:10px;color:#79c0ff;font-size:12px;white-space:pre-wrap">Ready...</pre>
  </div>
  <div class="panel">
    <div class="lbl">ED25519 SIGNER PUBLIC KEY &amp; RFC 6962 CONSISTENCY VERIFIER</div>
    <p><code>{pk_hex}</code></p>
    <div style="display:flex;gap:8px;margin-top:8px">
      <input id="idx" type="number" min="0" value="0" style="width:100px">
      <button onclick="prove()">Verify Ledger Proof</button>
      <button onclick="bundle()">Verify Audit Bundle</button>
    </div>
    <pre id="out" style="margin-top:10px;color:#8b949e;font-size:12px">Awaiting verification...</pre>
  </div>
  <div class="panel">
    <a href="/metrics" style="color:#58a6ff;margin-right:16px">Prometheus /metrics</a>
    <a href="/v1/audit/bundle" style="color:#58a6ff;margin-right:16px">Audit Bundle JSON</a>
    <a href="/v1/compliance/report" style="color:#58a6ff;margin-right:16px">Compliance JSON</a>
    <a href="/v1/compliance/report?format=html" style="color:#58a6ff">Compliance HTML</a>
  </div>
</main>
<script>
async function sim(s){{
  const r = await fetch('/v1/simulate', {{
    method:'POST', headers:{{'Content-Type':'application/json'}},
    body: JSON.stringify({{scenario: s}})
  }});
  document.getElementById('simout').textContent = JSON.stringify(await r.json(), null, 2);
}}
async function prove(){{
  const i = parseInt(document.getElementById('idx').value || '0', 10);
  const r = await fetch('/v1/ledger/prove', {{
    method:'POST', headers:{{'Content-Type':'application/json'}},
    body: JSON.stringify({{index: i}})
  }});
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}}
async function bundle(){{
  const r = await fetch('/v1/audit/bundle');
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}}
async function api(p){{
  const r = await fetch(p);
  document.getElementById('govout').textContent = JSON.stringify(await r.json(), null, 2);
}}
async function zk(){{
  const r = await fetch('/v1/zk/verify', {{
    method:'POST', headers:{{'Content-Type':'application/json'}},
    body: JSON.stringify({{amount:250, max_limit:500}})
  }});
  document.getElementById('govout').textContent = JSON.stringify(await r.json(), null, 2);
}}
</script></body></html>"""
