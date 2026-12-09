import { useState, type ChangeEvent } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CloudOff,
  Database,
  Download,
  FilePlus2,
  FolderClock,
  GitBranch,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UploadCloud,
  Wrench,
} from "lucide-react";
import { useCloudStore } from "../../app/store";
import { inspectUploadedPdf, MAX_PDF_INPUT_BYTES } from "../../shared/utils/pdfPlanExtractor";
import { isExternalReportJsonText } from "../../shared/utils/reportVerification";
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
  const activeJob = useCloudStore((s) => s.activeJob);
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const liveStages = useCloudStore((s) => s.liveStages);
  const autoDemoRunning = useCloudStore((s) => s.autoDemoRunning);
  const autoDemoNotice = useCloudStore((s) => s.autoDemoNotice);
  const requireAuth = useCloudStore((s) => s.requireAuth);
  const operator = useCloudStore((s) => s.operator);
  const refreshWorkspaceData = useCloudStore((s) => s.refreshWorkspaceData);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const openJob = useCloudStore((s) => s.openJob);
  const submitAndOpenPlan = useCloudStore((s) => s.submitAndOpenPlan);
  const importExternalReport = useCloudStore((s) => s.importExternalReport);
  const runSimulation = useCloudStore((s) => s.runSimulation);
  const exportActiveArtifact = useCloudStore((s) => s.exportActiveArtifact);
  const runAutoBaselineDemo = useCloudStore((s) => s.runAutoBaselineDemo);
  const pushToast = useCloudStore((s) => s.pushToast);

  const [quickBusy, setQuickBusy] = useState(false);

  async function handleQuickUpload(ev: ChangeEvent<HTMLInputElement>): Promise<void> {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (!file) return;
    setQuickBusy(true);
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const lower = file.name.toLowerCase();
      const hasPdfMagic =
        buf.length >= 5 &&
        buf[0] === 0x25 &&
        buf[1] === 0x50 &&
        buf[2] === 0x44 &&
        buf[3] === 0x46 &&
        buf[4] === 0x2d;

      if (lower.endsWith(".pdf") || hasPdfMagic) {
        if (buf.byteLength > MAX_PDF_INPUT_BYTES) {
          pushToast({ tone: "error", title: "PDF too large", detail: `${file.name} exceeds 10 MiB limit.` });
          return;
        }
        const pdfRes = await inspectUploadedPdf(file.name, buf);
        if (pdfRes.kind === "blastgraph_report_json" && pdfRes.jsonBytes) {
          await importExternalReport(pdfRes.jsonBytes, null, file.name);
          return;
        }
        if (pdfRes.kind === "terraform_plan_json" && pdfRes.jsonText) {
          await submitAndOpenPlan({ planText: pdfRes.jsonText, filename: file.name, targetSection: "graph" });
          return;
        }
        pushToast({
          tone: "info",
          title: `PDF scanned (${pdfRes.detectedResources.length} AWS refs)`,
          detail: "Open Upload & Pipeline to inspect full extracted PDF structure.",
        });
        setActiveSection("intake");
        return;
      }

      const text = new TextDecoder("utf-8", { fatal: false }).decode(buf);
      if (isExternalReportJsonText(text)) {
        await importExternalReport(buf, null, file.name);
        return;
      }
      await submitAndOpenPlan({ planText: text, filename: file.name, targetSection: "graph" });
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Quick upload failed",
        detail: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setQuickBusy(false);
    }
  }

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
          <input
            id="dash-quick-file"
            type="file"
            accept=".json,.pdf,application/json,application/pdf"
            className="sr-only"
            onChange={(e) => void handleQuickUpload(e)}
          />
          <button
            type="button"
            onClick={() => void refreshWorkspaceData()}
            className="obsidian-card inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:text-slate-100 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          <label
            htmlFor="dash-quick-file"
            className="obsidian-card inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-cyan-600/40 px-3 py-1.5 text-xs font-semibold text-cyan-800 hover:bg-cyan-50 dark:text-cyan-300 dark:hover:bg-cyan-950/35"
          >
            <UploadCloud className="h-3.5 w-3.5" />
            {quickBusy ? "Analyzing..." : "Auto-Analyze File (.json / .pdf)"}
          </label>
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

      {(autoDemoRunning || autoDemoNotice) && (
        <div
          aria-live="polite"
          className="rounded-lg border border-cyan-500/40 bg-cyan-50/75 p-3.5 text-xs text-cyan-950 dark:border-cyan-500/40 dark:bg-cyan-950/25 dark:text-cyan-100"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold">
              <Sparkles className={`h-4 w-4 text-cyan-700 dark:text-cyan-300 ${autoDemoRunning ? "animate-pulse" : ""}`} />
              <span>{autoDemoRunning ? "Running Automatic Offline Baseline Analysis…" : "Automatic Baseline Ready"}</span>
            </div>
            <span className="font-mono text-[10px] uppercase tracking-wider text-cyan-800 dark:text-cyan-300">
              {autoDemoRunning ? "PYODIDE WASM ACTIVE" : "100% REAL ENGINE OUTPUT"}
            </span>
          </div>
          {autoDemoNotice && <p className="mt-1 text-xs opacity-90">{autoDemoNotice}</p>}
          {autoDemoRunning && liveStages.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {liveStages.map((st) => (
                <span
                  key={st.stageId}
                  className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                    st.status === "COMPLETED"
                      ? "border-emerald-600/35 bg-emerald-500/15 text-emerald-900 dark:text-emerald-300"
                      : "border-cyan-600/35 bg-cyan-500/15 text-cyan-900 dark:text-cyan-200"
                  }`}
                >
                  {st.label}
                  {st.durationMs !== undefined ? ` (${st.durationMs}ms)` : "…"}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {activeBundle && (
        <section
          aria-label="Priority security intelligence brief"
          className="obsidian-panel rounded-xl border p-4 shadow-sm"
        >
          {(() => {
            const { report, manifest } = activeBundle;
            const confirmedPaths = report.graph.confirmed_path_count ?? 0;
            const topPath = report.graph.paths[0] ?? null;
            const sevRank = (s: string) => SEVERITY_ORDER.indexOf(s as (typeof SEVERITY_ORDER)[number]);
            const sortedFindings = [...report.findings].sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
            const topFinding = sortedFindings[0] ?? null;
            const optIds = (report.remediation?.selected_control_ids ?? []) as string[];
            const brokenCount = report.remediation?.broken_path_ids?.length ?? 0;
            const detEvaluated = Boolean(report.detection_matrix?.evaluated);

            return (
              <div className="space-y-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2.5 dark:border-slate-800">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      What BlastGraph Found &amp; What To Do Next
                    </h2>
                    <p className="text-[11px] text-slate-600 dark:text-slate-300">
                      Active Analysis: <code className="font-mono font-semibold">{activeJob?.filename ?? "report.json"}</code>{" "}
                      · SHA-256 <code className="font-mono">{manifest.report_sha256.slice(0, 12)}…</code>
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void exportActiveArtifact("html")}
                      className="obsidian-card inline-flex items-center gap-1 rounded border px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100 dark:text-slate-100 dark:hover:bg-slate-800"
                    >
                      <Download className="h-3 w-3" />
                      Download HTML Report
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                  {/* 1. Attack Surface & Top Path */}
                  <div className="obsidian-card flex flex-col justify-between rounded-lg border p-3">
                    <div>
                      <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                        <span>1. Attack Paths</span>
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                            confirmedPaths > 0
                              ? "bg-rose-500/15 text-rose-800 dark:text-rose-300"
                              : "bg-emerald-500/15 text-emerald-800 dark:text-emerald-300"
                          }`}
                        >
                          {confirmedPaths} CONFIRMED
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {topPath ? topPath.summary : "Zero reachable attack paths in model"}
                      </p>
                      <p className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                        {topPath
                          ? `${Math.max(0, topPath.node_ids.length - 1)} hop(s) · Target: ${topPath.target_node_id} · ${topPath.classification}`
                          : `Indeterminate paths: ${report.graph.indeterminate_path_count ?? 0}`}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setActiveSection("graph")}
                      className="mt-3 inline-flex items-center gap-1 text-xs font-semibold text-cyan-700 hover:underline dark:text-cyan-300"
                    >
                      <GitBranch className="h-3.5 w-3.5" />
                      Open Attack Graph
                    </button>
                  </div>

                  {/* 2. Highest Priority Finding */}
                  <div className="obsidian-card flex flex-col justify-between rounded-lg border p-3">
                    <div>
                      <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                        <span>2. Priority Finding</span>
                        <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] font-bold text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                          {topFinding ? topFinding.severity : "NONE"}
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {topFinding ? topFinding.title : "No security findings reported"}
                      </p>
                      <p className="mt-1 line-clamp-2 text-[11px] text-slate-600 dark:text-slate-300">
                        {topFinding
                          ? `${topFinding.affected_addresses[0] ?? topFinding.provenance.resource_address}: ${topFinding.explanation}`
                          : "Plan did not trigger rule violations across evaluated engines."}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setActiveSection("findings")}
                      className="mt-3 inline-flex items-center gap-1 text-xs font-semibold text-cyan-700 hover:underline dark:text-cyan-300"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" />
                      Investigate Findings ({report.findings.length})
                    </button>
                  </div>

                  {/* 3. Recommended Next Action */}
                  <div className="obsidian-card flex flex-col justify-between rounded-lg border p-3">
                    <div>
                      <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                        <span>3. Recommended Fix</span>
                        <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-800 dark:text-emerald-300">
                          {optIds.length > 0 ? `${optIds.length} CONTROL(S)` : "BASELINE CLEAN"}
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {optIds.length > 0
                          ? `Apply ${optIds.join(", ")} in simulator (breaks ${brokenCount} path(s))`
                          : "No remediation cut-set controls required"}
                      </p>
                      <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-300">
                        Simulation only (no AWS edits) · Telemetry:{" "}
                        <span className="font-mono font-semibold">
                          {detEvaluated ? "EVALUATED" : "NOT_EVALUATED"}
                        </span>
                      </p>
                    </div>
                    <div className="mt-3 flex flex-wrap items-center gap-3">
                      <button
                        type="button"
                        onClick={() => {
                          if (activeJob && !activeJob.upload_id.startsWith("external-") && optIds.length > 0) {
                            void runSimulation(optIds);
                          }
                          setActiveSection("remediation");
                        }}
                        className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-700 hover:underline dark:text-cyan-300"
                      >
                        <Wrench className="h-3.5 w-3.5" />
                        Simulate Optimal Fix
                      </button>
                      <button
                        type="button"
                        onClick={() => setActiveSection("detection")}
                        className="text-[11px] font-medium text-slate-600 hover:underline dark:text-slate-300"
                      >
                        Detection Matrix
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            );
          })()}
        </section>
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
              <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
                <button
                  type="button"
                  onClick={() => setActiveSection("intake")}
                  className="rounded-md bg-cyan-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600"
                >
                  Upload First Plan
                </button>
                {backendMode === "browser-native" && (
                  <button
                    type="button"
                    disabled={autoDemoRunning}
                    onClick={() => void runAutoBaselineDemo()}
                    className="obsidian-card rounded-md border px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50 dark:text-slate-100 dark:hover:bg-slate-800"
                  >
                    Run Baseline Demo
                  </button>
                )}
              </div>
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
