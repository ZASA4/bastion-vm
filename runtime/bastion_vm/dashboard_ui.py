"""Zero-dependency dark industrial workstation dashboard served at GET /ui."""

import html


def render_dashboard_html(state) -> str:
    sh = state.shadow.stats()
    with state.lock:
        c = dict(state.counters)
        usd_saved = state.usd_saved
    cards = [
        ("REQUESTS", str(c.get("requests", 0)), "#58a6ff"),
        ("INJECTIONS BLOCKED", str(c.get("blocked_injection", 0)), "#f85149"),
        ("CANARY KILLS", str(c.get("canary_kills", 0)), "#ff7b72"),
        ("ANOMALY ALERTS", str(c.get("anomaly_alerts", 0)), "#d29922"),
        ("SECRETS REDACTED", str(c.get("redacted_secrets", 0)), "#3fb950"),
        ("USD SAVED", f"${usd_saved:.2f}", "#3fb950"),
        ("COW ROLLBACKS", str(c.get("cow_rollbacks", 0)), "#a371f7"),
        ("SHADOW DRIFT", str(sh["would_block"]), "#e3b341"),
    ]
    card_html = "".join(
        f"<div class='card'><div class='lbl'>{html.escape(lbl)}</div>"
        f"<div class='val' style='color:{col}'>{html.escape(val)}</div></div>"
        for lbl, val, col in cards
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
  .grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}}
  .card{{background:#11161d;border:1px solid #21262d;border-radius:6px;padding:14px}}
  .lbl{{font-size:11px;color:#8b949e;letter-spacing:.08em}}
  .val{{font-size:28px;font-weight:700;margin-top:6px}}
  .panel{{background:#11161d;border:1px solid #21262d;border-radius:6px;padding:16px;margin-bottom:16px}}
  input,button{{background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:4px;padding:8px 10px;font-family:inherit}}
  button{{background:#238636;border-color:#2ea043;cursor:pointer;font-weight:600}}
  code{{color:#79c0ff;word-break:break-all}}
</style></head><body>
<header>
  <div><strong>BASTION-VM</strong> <span style="color:#8b949e">// SOVEREIGN AI EXECUTION CONTROL PLANE</span></div>
  <div><span class="badge">v1.0.0</span> <span class="badge">POLICY v{pver}</span> <span class="badge">LEDGER {lcnt}</span></div>
</header>
<main>
  <div class="grid">{card_html}</div>
  <div class="panel">
    <div class="lbl">ED25519 SIGNER PUBLIC KEY</div>
    <p><code>{pk_hex}</code></p>
    <div class="lbl">1-CLICK SELECTIVE-DISCLOSURE PROOF VERIFIER</div>
    <div style="display:flex;gap:8px;margin-top:8px">
      <input id="idx" type="number" min="0" value="0" style="width:100px">
      <button onclick="prove()">Verify Ledger Receipt</button>
    </div>
    <pre id="out" style="margin-top:10px;color:#8b949e;font-size:12px">Awaiting verification...</pre>
  </div>
  <div class="panel">
    <a href="/metrics" style="color:#58a6ff;margin-right:16px">Prometheus /metrics</a>
    <a href="/v1/compliance/report" style="color:#58a6ff;margin-right:16px">Compliance JSON</a>
    <a href="/v1/compliance/report?format=html" style="color:#58a6ff">Compliance HTML</a>
  </div>
</main>
<script>
async function prove(){{
  const i = parseInt(document.getElementById('idx').value || '0', 10);
  const r = await fetch('/v1/ledger/prove', {{
    method:'POST', headers:{{'Content-Type':'application/json'}},
    body: JSON.stringify({{index: i}})
  }});
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}}
</script></body></html>"""
