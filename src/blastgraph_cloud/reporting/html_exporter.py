"""Sanitized standalone HTML report exporter using Python standard library only."""

from __future__ import annotations

import html
from typing import Any


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def build_cloud_html_report(
    bundle: dict[str, Any],
    *,
    upload_id: str,
    filename: str = "plan.json",
    mode: str = "OFFLINE",
    operator_id: str | None = None,
) -> str:
    """Render a self-contained, XSS-safe HTML security evidence report with zero external URLs."""
    report = bundle.get("report", {})
    manifest = bundle.get("manifest", {})
    summary = bundle.get("summary", {})
    meta = report.get("metadata", {})
    res_sum = report.get("resource_summary", {})
    graph = report.get("graph", {})
    findings = report.get("findings", [])
    paths = graph.get("paths", [])
    rem = report.get("remediation", {})
    candidates = rem.get("candidates", [])
    det = report.get("detection_matrix", {})
    det_rows = det.get("rows", [])
    engines = report.get("engine_statuses", {})
    timings = (
        meta.get("engine_timings_ms")
        or manifest.get("runtime_diagnostics", {}).get("engine_timings_ms")
        or {}
    )

    confirmed = summary.get("confirmed_path_count", 0)
    potential = summary.get("potential_path_count", 0)
    indet = summary.get("indeterminate_path_count", 0)

    finding_html = (
        "\n".join(
            f"<tr><td><code>{_esc(f.get('rule_id'))}</code><br><small>{_esc(f.get('finding_id'))}</small></td>"
            f"<td><strong>{_esc(f.get('severity'))}</strong></td>"
            f"<td>{_esc(f.get('confidence'))}</td>"
            f"<td><code>{_esc(f.get('classification'))}</code></td>"
            f"<td><strong>{_esc(f.get('title'))}</strong><br>"
            f"<small>{_esc(f.get('provenance', {}).get('resource_address'))} — "
            f"<code>{_esc(f.get('provenance', {}).get('json_pointer'))}</code></small><br>"
            f"<p>{_esc(f.get('explanation'))}</p></td>"
            f"<td>{_esc(f.get('recommendation'))}</td></tr>"
            for f in findings
        )
        or '<tr><td colspan="6">Zero security findings identified in modeled baseline.</td></tr>'
    )

    path_html = (
        "\n".join(
            f"<tr><td><code>{_esc(p.get('path_id'))}</code></td>"
            f"<td><code>{_esc(p.get('classification'))}</code></td>"
            f"<td>{_esc(p.get('confidence'))}</td>"
            f"<td><code>{_esc(p.get('summary'))}</code></td></tr>"
            for p in paths
        )
        or '<tr><td colspan="4">Zero attack paths identified.</td></tr>'
    )

    rem_html = (
        "\n".join(
            f"<tr><td><code>{_esc(c.get('control_id'))}</code></td>"
            f"<td>{_esc(c.get('title'))}</td>"
            f"<td><code>{_esc(c.get('target_resource'))}</code></td>"
            f"<td>{_esc(c.get('cost_weight'))}</td>"
            f"<td>{_esc(c.get('rationale'))}</td></tr>"
            for c in candidates
        )
        or '<tr><td colspan="5">No remediation candidates needed.</td></tr>'
    )

    engine_html = "\n".join(
        f"<tr><td>{_esc(entry.get('engine', key))}</td>"
        f"<td><code>{_esc(entry.get('status'))}</code></td>"
        f"<td>{_esc(entry.get('evaluated_items_count', 0))}</td>"
        f"<td>{_esc(entry.get('reason'))}</td></tr>"
        for key, entry in engines.items()
    )

    det_html = (
        "\n".join(
            f"<tr><td><code>{_esc(r.get('edge_id'))}</code></td>"
            f"<td><code>{_esc(r.get('action_or_protocol'))}</code></td>"
            f"<td><code>{_esc(r.get('overall_status'))}</code></td>"
            f"<td>{_esc(r.get('notes'))}</td></tr>"
            for r in det_rows
        )
        or '<tr><td colspan="4">No detection rows generated.</td></tr>'
    )

    total_ms = timings.get("total_ms")
    total_ms_str = f"{float(total_ms):.3f} ms" if isinstance(total_ms, (int, float)) else "n/a"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>BlastGraph Cloud Report — {_esc(upload_id)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 24px auto; max-width: 1120px; padding: 0 16px; color: #0f172a; background: #f8fafc; line-height: 1.5; }}
  h1, h2 {{ border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin: 16px 0; }}
  .card {{ background: #ffffff; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; }}
  .label {{ font-size: 11px; text-transform: uppercase; color: #475569; font-weight: 700; }}
  .val {{ font-family: ui-monospace, monospace; font-size: 12px; margin-top: 4px; word-break: break-all; }}
  .notice {{ border-left: 4px solid #b45309; background: #fef3c7; color: #78350f; padding: 10px 14px; margin: 12px 0; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; background: #ffffff; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #e2e8f0; font-size: 11px; text-transform: uppercase; }}
  code {{ font-family: ui-monospace, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }}
</style>
</head>
<body>
  <h1>NAENSTUDIOS BlastGraph Cloud — Evidence Report</h1>
  <div class="notice">
    <strong>Operating Mode:</strong> {_esc(mode)} |
    <strong>Simulation Disclaimer:</strong> SIMULATION ONLY — NO INFRASTRUCTURE MODIFIED.
    <strong>Redaction Notice:</strong> {_esc(meta.get("non_exhaustive_redaction_notice", "Automated secret redaction is non-exhaustive."))}
  </div>
  <div class="grid">
    <div class="card"><div class="label">Job / Upload ID</div><div class="val">{_esc(upload_id)}</div></div>
    <div class="card"><div class="label">Source Filename &amp; Operator</div><div class="val">{_esc(filename)} ({_esc(operator_id or "local-cli")})</div></div>
    <div class="card"><div class="label">Generated Timestamp (UTC)</div><div class="val">{_esc(manifest.get("timestamp", ""))}</div></div>
    <div class="card"><div class="label">Canonical Report SHA-256</div><div class="val">{_esc(manifest.get("report_sha256", ""))}</div></div>
    <div class="card"><div class="label">Input Plan SHA-256</div><div class="val">{_esc(manifest.get("input_sha256", ""))}</div></div>
    <div class="card"><div class="label">Paths (Confirmed / Potential / Indet.)</div><div class="val">{confirmed} / {potential} / {indet}</div></div>
    <div class="card"><div class="label">Findings / Redacted / Unknown</div><div class="val">{len(findings)} / {_esc(res_sum.get("redacted_count", 0))} / {_esc(res_sum.get("unknown_count", 0))}</div></div>
    <div class="card"><div class="label">Measured Pipeline Duration</div><div class="val">{_esc(total_ms_str)}</div></div>
  </div>
  <h2>Security Findings</h2>
  <table><thead><tr><th>Rule</th><th>Severity</th><th>Confidence</th><th>Classification</th><th>Finding &amp; Provenance</th><th>Remediation</th></tr></thead><tbody>{finding_html}</tbody></table>
  <h2>Attack Paths</h2>
  <table><thead><tr><th>Path ID</th><th>Classification</th><th>Confidence</th><th>Path Summary</th></tr></thead><tbody>{path_html}</tbody></table>
  <h2>Remediation Candidates (Simulation Only)</h2>
  <table><thead><tr><th>Control ID</th><th>Title</th><th>Target</th><th>Cost</th><th>Rationale</th></tr></thead><tbody>{rem_html}</tbody></table>
  <h2>Detection Matrix ({_esc(det.get("status", "NOT_EVALUATED"))})</h2>
  <table><thead><tr><th>Edge</th><th>Protocol / Action</th><th>Overall</th><th>Notes</th></tr></thead><tbody>{det_html}</tbody></table>
  <h2>Engine Execution Statuses</h2>
  <table><thead><tr><th>Engine</th><th>Status</th><th>Items</th><th>Execution Note</th></tr></thead><tbody>{engine_html}</tbody></table>
</body>
</html>
"""
