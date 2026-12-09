import type { AnalysisBundle } from "../shared/types/cloudTypes";

function esc(value: unknown): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function buildBrowserCloudHtmlReport(
  bundle: AnalysisBundle,
  params: {
    uploadId: string;
    filename: string;
    mode: string;
    operatorId?: string | null;
    runtimeLabel?: string;
  },
): string {
  const report = bundle.report;
  const manifest = bundle.manifest;
  const summary = bundle.summary;
  const findings = report.findings ?? [];
  const paths = report.graph?.paths ?? [];
  const candidates = report.remediation?.candidates ?? [];
  const detRows = report.detection_matrix?.rows ?? [];
  const engines = report.engine_statuses ?? {};
  const timings =
    report.metadata?.engine_timings_ms ??
    manifest.runtime_diagnostics?.engine_timings_ms ??
    {};

  const confirmed = summary.confirmed_path_count ?? 0;
  const potential = summary.potential_path_count ?? 0;
  const indeterminate = summary.indeterminate_path_count ?? 0;

  const findingRows =
    findings.length === 0
      ? `<tr><td colspan="6">Zero security findings identified in modeled baseline.</td></tr>`
      : findings
          .map(
            (f) => `<tr>
<td><code>${esc(f.rule_id)}</code><br><small>${esc(f.finding_id)}</small></td>
<td><strong>${esc(f.severity)}</strong></td>
<td>${esc(f.confidence)}</td>
<td><code>${esc(f.classification)}</code></td>
<td><strong>${esc(f.title)}</strong><br><small>${esc(f.provenance.resource_address)} — <code>${esc(f.provenance.json_pointer)}</code></small><br><p>${esc(f.explanation)}</p></td>
<td>${esc(f.recommendation)}</td>
</tr>`,
          )
          .join("\n");

  const pathRows =
    paths.length === 0
      ? `<tr><td colspan="4">Zero attack paths identified.</td></tr>`
      : paths
          .map(
            (p) => `<tr>
<td><code>${esc(p.path_id)}</code></td>
<td><code>${esc(p.classification)}</code></td>
<td>${esc(p.confidence)}</td>
<td><code>${esc(p.summary)}</code></td>
</tr>`,
          )
          .join("\n");

  const remRows =
    candidates.length === 0
      ? `<tr><td colspan="5">No remediation candidates needed.</td></tr>`
      : candidates
          .map(
            (c) => `<tr>
<td><code>${esc(c.control_id)}</code></td>
<td>${esc(c.title)}</td>
<td><code>${esc(c.target_resource)}</code></td>
<td>${esc(c.cost_weight)}</td>
<td>${esc(c.rationale)}</td>
</tr>`,
          )
          .join("\n");

  const engineRows = Object.entries(engines)
    .map(
      ([k, v]) => `<tr>
<td>${esc(v.engine || k)}</td>
<td><code>${esc(v.status)}</code></td>
<td>${esc(v.evaluated_items_count)}</td>
<td>${esc(v.reason)}</td>
</tr>`,
    )
    .join("\n");

  const detHtml =
    detRows.length === 0
      ? `<tr><td colspan="4">No detection rows generated.</td></tr>`
      : detRows
          .map(
            (r) => `<tr>
<td><code>${esc(r.edge_id)}</code></td>
<td><code>${esc(r.action_or_protocol)}</code></td>
<td><code>${esc(r.overall_status)}</code></td>
<td>${esc(r.notes)}</td>
</tr>`,
          )
          .join("\n");

  const totalMs = timings.total_ms;
  const totalMsStr = typeof totalMs === "number" ? `${totalMs.toFixed(3)} ms` : "n/a";

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>BlastGraph Cloud Report — ${esc(params.uploadId)}</title>
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 24px auto; max-width: 1120px; padding: 0 16px; color: #0f172a; background: #f8fafc; line-height: 1.5; }
  h1, h2 { border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin: 16px 0; }
  .card { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; }
  .label { font-size: 11px; text-transform: uppercase; color: #475569; font-weight: 700; }
  .val { font-family: ui-monospace, monospace; font-size: 12px; margin-top: 4px; word-break: break-all; }
  .notice { border-left: 4px solid #b45309; background: #fef3c7; color: #78350f; padding: 10px 14px; margin: 12px 0; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 24px; background: #ffffff; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #e2e8f0; font-size: 11px; text-transform: uppercase; }
  code { font-family: ui-monospace, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
</style>
</head>
<body>
  <h1>NAENSTUDIOS BlastGraph Cloud — Offline Evidence Report</h1>
  <div class="notice">
    <strong>Runtime:</strong> ${esc(params.runtimeLabel ?? "Browser-Native Pyodide + IndexedDB")} |
    <strong>Operating Mode:</strong> ${esc(params.mode)} |
    <strong>Zero External / AWS Calls:</strong> true |
    <strong>Notice:</strong> ${esc(report.metadata.non_exhaustive_redaction_notice)}
  </div>
  <div class="grid">
    <div class="card"><div class="label">Upload ID / File</div><div class="val">${esc(params.uploadId)}<br>${esc(params.filename)}</div></div>
    <div class="card"><div class="label">Workspace / Operator</div><div class="val">${esc(params.operatorId ?? "local-browser-workspace")}</div></div>
    <div class="card"><div class="label">Generated UTC</div><div class="val">${esc(manifest.timestamp)}</div></div>
    <div class="card"><div class="label">Canonical Report SHA-256</div><div class="val">${esc(manifest.report_sha256)}</div></div>
    <div class="card"><div class="label">Input SHA-256</div><div class="val">${esc(manifest.input_sha256)}</div></div>
    <div class="card"><div class="label">Paths (Conf / Pot / Indet)</div><div class="val">${confirmed} / ${potential} / ${indeterminate}</div></div>
    <div class="card"><div class="label">Findings / Remediation</div><div class="val">${findings.length} findings · ${esc(report.remediation.status)} (cost ${esc(report.remediation.total_cost)})</div></div>
    <div class="card"><div class="label">Pipeline Time</div><div class="val">${esc(totalMsStr)}</div></div>
  </div>
  <h2>Security Findings</h2>
  <table><thead><tr><th>Rule</th><th>Severity</th><th>Confidence</th><th>Classification</th><th>Finding &amp; Provenance</th><th>Recommended Remediation</th></tr></thead><tbody>${findingRows}</tbody></table>
  <h2>Attack Paths</h2>
  <table><thead><tr><th>Path ID</th><th>Classification</th><th>Confidence</th><th>Summary</th></tr></thead><tbody>${pathRows}</tbody></table>
  <h2>Remediation Candidates (Simulation Only)</h2>
  <table><thead><tr><th>Control ID</th><th>Title</th><th>Target</th><th>Cost</th><th>Rationale</th></tr></thead><tbody>${remRows}</tbody></table>
  <h2>Detection Coverage Matrix</h2>
  <table><thead><tr><th>Edge ID</th><th>Protocol / Action</th><th>Status</th><th>Notes</th></tr></thead><tbody>${detHtml}</tbody></table>
  <h2>Engine Execution Statuses</h2>
  <table><thead><tr><th>Engine</th><th>Status</th><th>Items</th><th>Reason</th></tr></thead><tbody>${engineRows}</tbody></table>
</body>
</html>`;
}
