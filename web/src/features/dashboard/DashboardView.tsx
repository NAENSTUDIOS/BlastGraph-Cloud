import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CloudOff,
  Database,
  FilePlus2,
  FolderClock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useCloudStore } from "../../app/store";
import { PostureConstellationSvg } from "./PostureConstellationSvg";

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;

function sevToneClass(sev: string): string {
  switch (sev) {
    case "CRITICAL":
      return "bg-rose-500";
    case "HIGH":
      return "bg-orange-500";
    case "MEDIUM":
      return "bg-amber-500";
    case "LOW":
      return "bg-sky-500";
    default:
      return "bg-slate-400";
  }
}

export function DashboardView() {
  const health = useCloudStore((s) => s.health);
  const backendMode = useCloudStore((s) => s.backendMode);
  const storageLabel = backendMode === "browser-native" ? "IndexedDB" : "SQLite";
  const metrics = useCloudStore((s) => s.dashboardMetrics);
  const recentJobs = useCloudStore((s) => s.recentJobs);
  const requireAuth = useCloudStore((s) => s.requireAuth);
  const operator = useCloudStore((s) => s.operator);
  const refreshWorkspaceData = useCloudStore((s) => s.refreshWorkspaceData);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const openJob = useCloudStore((s) => s.openJob);

  if (requireAuth && !operator) {
    return (
      <div className="obsidian-panel mx-auto max-w-3xl rounded-xl border p-6 shadow-sm">
        <div className="flex items-start gap-3">
          <ShieldCheck className="mt-0.5 h-6 w-6 text-cyan-600 dark:text-cyan-400" />
          <div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              Local RBAC Authentication Required
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
              This Mode 1 Offline server enforces local PBKDF2 authentication. Sign in via Auth
              &amp; Mode Settings to view persisted SQLite metrics, submit Terraform plans, or
              export reports.
            </p>
            <button
              type="button"
              onClick={() => setActiveSection("settings")}
              className="mt-4 inline-flex items-center gap-2 rounded-md bg-cyan-700 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-600"
            >
              Open Sign-In &amp; Mode Settings
              <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </div>
    );
  }

  const quotaUsed = metrics?.quota.used ?? 0;
  const quotaLimit = Math.max(1, metrics?.quota.limit ?? 1);
  const quotaPct = Math.min(100, Math.round((quotaUsed / quotaLimit) * 100));
  const maxSevCount = Math.max(
    1,
    ...SEVERITY_ORDER.map((k) => metrics?.severity_totals?.[k] ?? 0),
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            BlastGraph Cloud Operations Dashboard
          </h1>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
            NAENSTUDIOS Obsidian / Nexus Aurora workspace backed by{" "}
            <code className="font-mono">{health?.storage.sqlite_path ?? "IndexedDB"}</code>. Zero live AWS scans or external calls.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void refreshWorkspaceData()}
            className="obsidian-card inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:text-slate-100 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => setActiveSection("intake")}
            className="inline-flex items-center gap-1.5 rounded-md bg-cyan-700 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600"
          >
            <FilePlus2 className="h-3.5 w-3.5" />
            Analyze Plan
          </button>
        </div>
      </div>

      {/* Mode 1 Offline / AWS Connected honesty strip */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-50 p-4 dark:bg-emerald-950/25">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-900 dark:text-emerald-200">
              <Database className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />
              <span>MODE 1 — COMPLETE OFFLINE ACTIVE</span>
            </div>
            <span className="rounded border border-emerald-600/35 bg-emerald-600/15 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-900 dark:text-emerald-200">
              {health?.storage.sqlite_path?.startsWith("IndexedDB") ? "BROWSER WASM + INDEXEDDB" : "127.0.0.1 LOOPBACK"}
            </span>
          </div>
          <p className="mt-1.5 text-xs text-emerald-900/90 dark:text-emerald-200/90">
            Pinned core <code className="font-mono">v{health?.core_version ?? "1.0.0"}</code>{" "}
            executes offline inside {health?.storage.sqlite_path?.startsWith("IndexedDB") ? "a Pyodide Web Worker + IndexedDB" : "local Python + SQLite WAL"} with RFC 8785 JCS manifests and static HTML export.
          </p>
        </div>

        <div className="obsidian-panel rounded-lg border p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <CloudOff className="h-4 w-4 text-slate-600 dark:text-slate-300" />
              <span>MODE 2 — AWS CONNECTED STATUS</span>
            </div>
            <span className="rounded border border-slate-300 bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-bold text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200">
              {health?.aws_connected ? "CONNECTED" : "DISCONNECTED"}
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-300">
            Zero live AWS calls or fake metrics. Deploy customer-owned SAM S3/Lambda/DynamoDB and run{" "}
            <code className="font-mono">blastgraph-cloud --mode AWS_CONNECTED</code> when authorized.
          </p>
        </div>
      </div>

      {metrics?.recovered_from_corruption && (
        <div className="rounded-lg border border-amber-500/60 bg-amber-50 p-3 text-xs text-amber-950 dark:bg-amber-950/40 dark:text-amber-200">
            <div className="flex items-center gap-2 font-semibold">
              <AlertTriangle className="h-4 w-4" />
              <span>{storageLabel} Store Quarantined &amp; Recovered</span>
            </div>
            <p className="mt-1">
              A corrupted local {storageLabel} store was quarantined and re-initialized. Check Evidence
              &amp; Export for the recovery audit log.
            </p>
          </div>
        )}

      {/* Central Graphical Security Posture Constellation */}
      <PostureConstellationSvg
        metrics={metrics}
        recentJobs={recentJobs}
        storageLabel={storageLabel}
      />

      {/* Operational Capacity + Severity + Recent Jobs */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-4">
          {/* Operational Summary Strip */}
          <div className="obsidian-panel rounded-xl border p-4">
            <div className="flex items-center justify-between text-xs font-semibold text-slate-900 dark:text-slate-100">
              <span>Workspace Throughput &amp; Quota</span>
              <span className="tabular-nums font-mono text-cyan-700 dark:text-cyan-300">
                {quotaUsed}/{quotaLimit}
              </span>
            </div>
            <div className="mt-2.5 h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
              <div
                className={`h-full rounded-full ${
                  quotaPct >= 90 ? "bg-rose-500" : quotaPct >= 70 ? "bg-amber-500" : "bg-cyan-600 dark:bg-cyan-400"
                }`}
                style={{ width: `${quotaPct}%` }}
              />
            </div>
            <div className="mt-3 grid grid-cols-3 gap-2 border-t border-slate-200 pt-3 font-mono text-xs dark:border-slate-800">
              <div>
                <div className="text-[10px] text-slate-500 uppercase dark:text-slate-400">Jobs</div>
                <div className="tabular-nums font-bold">{metrics?.total_jobs ?? 0}</div>
              </div>
              <div>
                <div className="text-[10px] text-slate-500 uppercase dark:text-slate-400">Findings</div>
                <div className="tabular-nums font-bold">{metrics?.total_findings ?? 0}</div>
              </div>
              <div>
                <div className="text-[10px] text-slate-500 uppercase dark:text-slate-400">Remaining</div>
                <div className="tabular-nums font-bold">{metrics?.quota.remaining ?? 0}</div>
              </div>
            </div>
          </div>

          {/* Severity Distribution */}
          <div className="obsidian-panel rounded-xl border p-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <ShieldAlert className="h-4 w-4 text-rose-600 dark:text-rose-400" />
              <h2>Severity Distribution</h2>
            </div>
            <div className="mt-3.5 space-y-2.5">
              {SEVERITY_ORDER.map((sev) => {
                const count = metrics?.severity_totals?.[sev] ?? 0;
                const widthPct = Math.round((count / maxSevCount) * 100);
                return (
                  <div key={sev} className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="font-mono font-medium text-slate-700 dark:text-slate-200">
                        {sev}
                      </span>
                      <span className="tabular-nums font-mono text-slate-600 dark:text-slate-300">
                        {count}
                      </span>
                    </div>
                    <div className="h-2 w-full rounded bg-slate-200 dark:bg-slate-800">
                      <div
                        className={`h-2 rounded ${sevToneClass(sev)}`}
                        style={{ width: `${count > 0 ? Math.max(4, widthPct) : 0}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Recent Local Jobs Table */}
        <div className="obsidian-panel rounded-xl border p-4 xl:col-span-8">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <FolderClock className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
              <h2>Recent Persisted Analyses</h2>
            </div>
            <button
              type="button"
              onClick={() => setActiveSection("jobs")}
              className="text-xs font-medium text-cyan-700 hover:underline dark:text-cyan-400"
            >
              View full history
            </button>
          </div>

          {recentJobs.length === 0 ? (
            <div className="obsidian-card mt-6 rounded-md border border-dashed p-8 text-center">
              <Activity className="mx-auto h-6 w-6 text-slate-500 dark:text-slate-400" />
              <p className="mt-2 text-xs font-medium text-slate-700 dark:text-slate-200">
                No Terraform plans analyzed yet in this local workspace.
              </p>
              <button
                type="button"
                onClick={() => setActiveSection("intake")}
                className="mt-3 rounded-md bg-cyan-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600"
              >
                Upload First Plan
              </button>
            </div>
          ) : (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-300 text-slate-600 dark:border-slate-800 dark:text-slate-300">
                  <tr>
                    <th className="py-2 pr-3 font-semibold">Filename</th>
                    <th className="py-2 pr-3 font-semibold">State</th>
                    <th className="py-2 pr-3 font-semibold">Confirmed</th>
                    <th className="py-2 pr-3 font-semibold">Findings</th>
                    <th className="py-2 text-right font-semibold">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                  {recentJobs.slice(0, 7).map((job) => (
                    <tr key={job.upload_id} className="hover:bg-slate-50 dark:hover:bg-slate-800/35">
                      <td className="py-2.5 pr-3 font-mono font-medium text-slate-900 dark:text-slate-100">
                        <div>{job.filename}</div>
                        <div className="text-[10px] text-slate-500 dark:text-slate-400">
                          {job.upload_id.slice(0, 8)}…
                        </div>
                      </td>
                      <td className="py-2.5 pr-3">
                        <span
                          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                            job.state === "COMPLETED"
                              ? "border-emerald-600/35 bg-emerald-500/15 text-emerald-800 dark:text-emerald-300"
                              : job.state === "PROCESSING"
                                ? "border-cyan-600/35 bg-cyan-500/15 text-cyan-800 dark:text-cyan-300"
                                : "border-rose-600/35 bg-rose-500/15 text-rose-800 dark:text-rose-300"
                          }`}
                        >
                          {job.state}
                        </span>
                      </td>
                      <td className="tabular-nums py-2.5 pr-3 font-mono text-slate-800 dark:text-slate-200">
                        {job.summary?.confirmed_path_count ?? 0}
                      </td>
                      <td className="tabular-nums py-2.5 pr-3 font-mono text-slate-800 dark:text-slate-200">
                        {job.summary?.total_findings ?? 0}
                      </td>
                      <td className="py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => void openJob(job)}
                          className="rounded border border-slate-300 px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
                        >
                          {job.state === "COMPLETED" ? "Inspect" : "Details"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
