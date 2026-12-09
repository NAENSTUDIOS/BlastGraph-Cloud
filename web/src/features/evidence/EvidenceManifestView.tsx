import { Download, FileCheck2, History, Info, Shield } from "lucide-react";
import { useCloudStore } from "../../app/store";
import { EngineStatusBadge, ForensicCodeBlock } from "../../shared/components/ObsidianPrimitives";

export function EvidenceManifestView() {
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const activeJob = useCloudStore((s) => s.activeJob);
  const backendMode = useCloudStore((s) => s.backendMode);
  const storageLabel = backendMode === "browser-native" ? "IndexedDB" : "SQLite";
  const importedHashStatus = useCloudStore((s) => s.importedHashStatus);
  const importedStatusNote = useCloudStore((s) => s.importedStatusNote);
  const auditEvents = useCloudStore((s) => s.auditEvents);
  const exportActiveArtifact = useCloudStore((s) => s.exportActiveArtifact);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const pushToast = useCloudStore((s) => s.pushToast);

  const timings =
    activeBundle?.report.metadata?.engine_timings_ms ??
    activeBundle?.manifest.runtime_diagnostics?.engine_timings_ms ??
    activeBundle?.runtime_diagnostics?.engine_timings_ms ??
    {};
  const timingEntries = Object.entries(timings);
  const maxMs = Math.max(
    0.001,
    ...timingEntries.filter(([k]) => k !== "total_ms").map(([, v]) => Number(v) || 0),
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Evidence, Integrity Manifest &amp; Export
          </h1>
          <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
            Cryptographic RFC 8785 JCS checksums, engine statuses, Engine 6 detection matrix, and {storageLabel} audit history.
          </p>
        </div>

        {activeJob && activeJob.state === "COMPLETED" && (
          <div className="flex flex-wrap items-center gap-2">
            {(["html", "json", "manifest", "summary", "svg"] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                onClick={() => void exportActiveArtifact(fmt)}
                className="obsidian-card inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:text-slate-100 dark:hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" />
                Download {fmt.toUpperCase()}
              </button>
            ))}
          </div>
        )}
      </div>

      {!activeBundle ? (
        <div className="obsidian-panel rounded-lg border p-5 text-center text-xs text-slate-600 dark:text-slate-300">
          Select a completed job to view its cryptographic manifest, detection matrix, and downloads.
          <div className="mt-3">
            <button
              type="button"
              onClick={() => setActiveSection("jobs")}
              className="rounded-md bg-cyan-700 px-3 py-1.5 font-semibold text-white hover:bg-cyan-600"
            >
              Browse Jobs
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* Cryptographic Manifest */}
          {importedHashStatus !== "NONE" && importedStatusNote && (
            <div
              role="status"
              className={`rounded-xl border px-4 py-3 text-xs ${
                importedHashStatus === "VERIFIED"
                  ? "border-emerald-600/40 bg-emerald-50 text-emerald-950 dark:border-emerald-500/40 dark:bg-emerald-950/25 dark:text-emerald-100"
                  : importedHashStatus === "HASH_MISMATCH"
                    ? "border-rose-600/40 bg-rose-50 text-rose-950 dark:border-rose-500/40 dark:bg-rose-950/25 dark:text-rose-100"
                    : "border-amber-600/40 bg-amber-50 text-amber-950 dark:border-amber-500/40 dark:bg-amber-950/25 dark:text-amber-100"
              }`}
            >
              <strong className="font-mono">IMPORT STATUS: {importedHashStatus}</strong> — {importedStatusNote}
            </div>
          )}

          <div className="obsidian-panel space-y-3 rounded-xl border p-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <FileCheck2 className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
              <h2>Deterministic Cryptographic Manifest</h2>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <ForensicCodeBlock
                label="Input Plan SHA-256"
                value={activeBundle.manifest.input_sha256}
                onCopied={(txt) =>
                  pushToast({ tone: "success", title: txt ? "Copied Input SHA-256" : "Copy failed" })
                }
              />
              <ForensicCodeBlock
                label={`Canonical Report SHA-256 (${activeBundle.manifest.canonicalization})`}
                value={activeBundle.manifest.report_sha256}
                onCopied={(txt) =>
                  pushToast({ tone: "success", title: txt ? "Copied Report SHA-256" : "Copy failed" })
                }
              />
            </div>

            <div className="rounded-md border border-sky-600/35 bg-sky-50 p-3 text-xs dark:bg-sky-500/10">
              <div className="flex items-center gap-1.5 font-semibold text-sky-900 dark:text-sky-200">
                <Info className="h-4 w-4 shrink-0" />
                <span>What SHA-256 Proves vs. Does Not Prove</span>
              </div>
              <div className="mt-1.5 grid gap-2 text-[11px] text-sky-950/90 md:grid-cols-2 dark:text-sky-100/90">
                <div>
                  <strong>Proves:</strong> Exact RFC 8785 deterministic correspondence between the stored uploaded Terraform plan bytes and this JSON evidence model.
                </div>
                <div>
                  <strong>Does NOT Prove:</strong> Live AWS state outside the uploaded plan, Terraform apply success, or unresolved <code className="font-mono">after_unknown</code> fields.
                </div>
              </div>
            </div>
          </div>

          {/* Engine Status Matrix + Measured Timings */}
          <div className="obsidian-panel space-y-4 rounded-xl border p-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Shield className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
              <h2>Engine Execution &amp; Measured Timings</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-300">
                  <tr>
                    <th className="py-1.5 pr-3">Engine</th>
                    <th className="py-1.5 pr-3">Status</th>
                    <th className="py-1.5 pr-3">Evaluated</th>
                    <th className="py-1.5">Honest Explanation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {Object.values(activeBundle.report.engine_statuses ?? {}).map((st) => (
                    <tr key={st.engine}>
                      <td className="py-2 pr-3 font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {st.engine}
                      </td>
                      <td className="py-2 pr-3">
                        <EngineStatusBadge status={st.status} />
                      </td>
                      <td className="tabular-nums py-2 pr-3 font-mono">{st.evaluated_items_count}</td>
                      <td className="py-2 text-slate-700 dark:text-slate-300">{st.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {timingEntries.length > 0 && (
              <div className="grid grid-cols-2 gap-2.5 border-t border-slate-200 pt-3 sm:grid-cols-4 dark:border-slate-800">
                {timingEntries.map(([k, v]) => {
                  const pct =
                    k === "total_ms"
                      ? 100
                      : Math.min(100, Math.max(4, Math.round((Number(v) / maxMs) * 100)));
                  return (
                    <div key={k} className="obsidian-card rounded border p-2.5 text-xs">
                      <div className="font-mono text-[10px] text-slate-500 uppercase dark:text-slate-400">
                        {k}
                      </div>
                      <div className="tabular-nums mt-0.5 font-mono text-sm font-bold text-cyan-800 dark:text-cyan-300">
                        {Number(v).toFixed(3)} ms
                      </div>
                      <div className="mt-1.5 h-1.5 w-full rounded bg-slate-200 dark:bg-slate-800">
                        <div className="h-1.5 rounded bg-cyan-600 dark:bg-cyan-400" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Detection Matrix */}
          <div className="obsidian-panel rounded-xl border p-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Detection Coverage Matrix (Engine 6)
            </h2>
            {!activeBundle.report.detection_matrix.evaluated ? (
              <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">
                {activeBundle.report.detection_matrix.status_reason ??
                  "Telemetry not supplied; status is NOT_EVALUATED (never reported as covered)."}
              </p>
            ) : (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-300">
                    <tr>
                      <th className="py-1.5 pr-3">Edge</th>
                      <th className="py-1.5 pr-3">Action / Proto</th>
                      <th className="py-1.5 pr-3">Overall</th>
                      <th className="py-1.5">Notes</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {activeBundle.report.detection_matrix.rows.map((r) => (
                      <tr key={r.edge_id}>
                        <td className="py-1.5 pr-3 font-mono">{r.edge_id}</td>
                        <td className="py-1.5 pr-3 font-mono">{r.action_or_protocol}</td>
                        <td className="py-1.5 pr-3 font-mono font-semibold">{r.overall_status}</td>
                        <td className="py-1.5 text-slate-700 dark:text-slate-300">{r.notes}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {/* Local Audit Log */}
      <div className="obsidian-panel rounded-xl border p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
          <History className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
          <h2>Local Redacted Audit Log ({auditEvents.length})</h2>
        </div>
        {auditEvents.length === 0 ? (
          <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">No audit events recorded yet.</p>
        ) : (
          <div className="mt-3 max-h-64 overflow-y-auto overflow-x-auto">
            <table className="w-full text-left text-[11px]">
              <thead className="border-b border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-300">
                <tr>
                  <th className="py-1.5 pr-3">UTC Timestamp</th>
                  <th className="py-1.5 pr-3">Operator</th>
                  <th className="py-1.5 pr-3">Action</th>
                  <th className="py-1.5 pr-3">Outcome</th>
                  <th className="py-1.5">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 font-mono dark:divide-slate-800">
                {auditEvents.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-1.5 pr-3 text-slate-600 dark:text-slate-400">{ev.timestamp_utc}</td>
                    <td className="py-1.5 pr-3">{ev.operator_id}</td>
                    <td className="py-1.5 pr-3 font-semibold">{ev.action}</td>
                    <td className="py-1.5 pr-3">{ev.outcome}</td>
                    <td className="py-1.5 text-slate-700 dark:text-slate-300">{ev.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
