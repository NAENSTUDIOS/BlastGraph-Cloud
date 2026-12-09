import { useState, type DragEvent } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  FileJson,
  FileWarning,
  Lock,
  Play,
  ShieldCheck,
  Sparkles,
  Square,
  UploadCloud,
} from "lucide-react";
import { CloudApiError } from "../../api/cloudApi";
import { cloudRuntime } from "../../services/runtimeBackend";
import { useCloudStore } from "../../app/store";
import type { PreflightResult } from "../../shared/types/cloudTypes";

const SAMPLE_SCENARIOS = [
  { id: "scenario_1_bastion_to_rds.json", label: "Scenario 1: Bastion → Private RDS" },
  { id: "scenario_2_wildcard_iam_s3.json", label: "Scenario 2: Wildcard IAM → S3" },
  { id: "scenario_3_hardened_baseline.json", label: "Scenario 3: Hardened Baseline" },
] as const;

export function IntakeUploadView() {
  const backendMode = useCloudStore((s) => s.backendMode);
  const authToken = useCloudStore((s) => s.authToken);
  const requireAuth = useCloudStore((s) => s.requireAuth);
  const operator = useCloudStore((s) => s.operator);
  const liveStages = useCloudStore((s) => s.liveStages);
  const pushLiveStage = useCloudStore((s) => s.pushLiveStage);
  const resetLiveStages = useCloudStore((s) => s.resetLiveStages);
  const cancelActiveJob = useCloudStore((s) => s.cancelActiveJob);
  const applyCompletedJobResult = useCloudStore((s) => s.applyCompletedJobResult);
  const refreshWorkspaceData = useCloudStore((s) => s.refreshWorkspaceData);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const pushToast = useCloudStore((s) => s.pushToast);

  const [planName, setPlanName] = useState("plan.json");
  const [planText, setPlanText] = useState("");
  const [telemetryName, setTelemetryName] = useState<string | null>(null);
  const [telemetryText, setTelemetryText] = useState("");
  const [preflight, setPreflight] = useState<PreflightResult | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const isAuditor = requireAuth && operator?.role === "AUDITOR";
  const needsLogin = requireAuth && !operator;

  async function handlePlanFile(file: File): Promise<void> {
    setErrorMsg(null);
    setPreflight(null);
    if (!file.name.toLowerCase().endsWith(".json")) {
      const msg = `Unsupported file '${file.name}'. Upload a Terraform plan JSON (.json) export.`;
      setErrorMsg(msg);
      pushToast({ tone: "error", title: "Invalid file format", detail: msg });
      return;
    }
    const text = await file.text();
    setPlanName(file.name);
    setPlanText(text);
    pushToast({ tone: "info", title: `Loaded ${file.name}`, detail: `${file.size} bytes ready for preflight.` });
  }

  async function handleLoadSample(filename: string): Promise<void> {
    setErrorMsg(null);
    setPreflight(null);
    try {
      const res = await cloudRuntime.loadBundledSamplePlan(filename);
      setPlanName(res.filename);
      setPlanText(res.text);
      pushToast({
        tone: "info",
        title: `Loaded sample ${res.filename}`,
        detail: `${res.text.length.toLocaleString()} bytes ready for analysis.`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorMsg(msg);
      pushToast({ tone: "error", title: "Sample load failed", detail: msg });
    }
  }

  async function handleTelemetryFile(file: File): Promise<void> {
    setErrorMsg(null);
    const text = await file.text();
    setTelemetryName(file.name);
    setTelemetryText(text);
    pushToast({ tone: "info", title: `Attached telemetry fixture`, detail: file.name });
  }

  async function onDropPlan(ev: DragEvent<HTMLDivElement>): Promise<void> {
    ev.preventDefault();
    setDragOver(false);
    const dropped = ev.dataTransfer.files?.[0];
    if (dropped) {
      await handlePlanFile(dropped);
    }
  }

  async function handlePreflightCheck(): Promise<void> {
    if (!planText.trim()) return;
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const res = await cloudRuntime.runPreflight(planText, authToken, (ev) => pushLiveStage(ev));
      setPreflight(res.preflight);
      pushToast({
        tone: "success",
        title: "Preflight verified",
        detail: `${res.preflight.resource_changes_count} resource changes detected.`,
      });
    } catch (err) {
      const msg = err instanceof CloudApiError ? `[${err.code}] ${err.detail}` : String(err);
      setErrorMsg(msg);
      pushToast({ tone: "error", title: "Preflight validation failed", detail: msg });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleAnalyzeSubmit(): Promise<void> {
    if (!planText.trim()) {
      setErrorMsg("Select or paste a Terraform plan JSON file first.");
      return;
    }
    setErrorMsg(null);
    resetLiveStages([]);
    setSubmitting(true);
    try {
      const res = await cloudRuntime.submitAnalysisJob(
        {
          planText,
          filename: planName,
          telemetryText: telemetryText.trim() ? telemetryText : null,
        },
        authToken,
        (ev) => pushLiveStage(ev),
      );
      applyCompletedJobResult(res.job, res.bundle);
      await refreshWorkspaceData();
      pushToast({
        tone: "success",
        title: `Analysis complete (${res.upload_id.slice(0, 8)}…)`,
        detail: `${res.bundle.summary.total_findings} findings · ${res.bundle.summary.confirmed_path_count ?? 0} confirmed paths`,
      });
      setActiveSection("graph");
    } catch (err) {
      const msg = err instanceof CloudApiError ? `[${err.code}] ${err.detail}` : String(err);
      setErrorMsg(msg);
      pushToast({ tone: "error", title: "Analysis job failed", detail: msg });
      await refreshWorkspaceData();
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Terraform Plan Ingestion &amp; Pipeline
        </h1>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
          {backendMode === "loopback-server"
            ? "Connected to local 127.0.0.1 Python/SQLite server (/api/jobs)."
            : "Executes 100% locally in a Pyodide Web Worker using bundled blastgraph-core v1.0.0 and IndexedDB persistence (zero backend server or network calls)."}{" "}
          Secret values are redacted before storage, though automated detection is non-exhaustive.
        </p>
      </div>

      {needsLogin && (
        <div className="rounded-lg border border-amber-500/60 bg-amber-50 p-4 text-xs text-amber-950 dark:bg-amber-950/40 dark:text-amber-200">
          Unlock workspace via Auth &amp; Mode Settings before submitting plans.
        </div>
      )}

      {isAuditor && (
        <div className="rounded-lg border border-slate-300 bg-slate-100 p-4 text-xs text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200">
          <div className="flex items-center gap-2 font-semibold">
            <Lock className="h-4 w-4" />
            <span>Read-Only Auditor Session</span>
          </div>
          <p className="mt-1">
            AUDITOR operators can inspect persisted jobs and download JSON/HTML reports, while plan
            submission requires ANALYST or ADMIN role.
          </p>
        </div>
      )}

      {/* Bundled Sample Plan Quick Loader */}
      <div className="obsidian-panel flex flex-wrap items-center gap-2 rounded-lg border p-3">
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-800 dark:text-cyan-300">
          <Sparkles className="h-3.5 w-3.5" />
          Offline Bundled Fixtures:
        </span>
        {SAMPLE_SCENARIOS.map((sc) => (
          <button
            key={sc.id}
            type="button"
            disabled={submitting}
            onClick={() => void handleLoadSample(sc.id)}
            className="obsidian-card rounded-md border px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50 dark:text-slate-100 dark:hover:bg-slate-800"
          >
            {sc.label}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* Left: Upload & Preflight */}
        <div className="space-y-4 rounded-lg border border-slate-300 bg-white p-5 dark:border-slate-700 dark:bg-slate-900">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => void onDropPlan(e)}
            className={`rounded-lg border-2 border-dashed p-6 text-center transition-colors ${
              dragOver
                ? "border-cyan-500 bg-cyan-500/10"
                : "border-slate-300 bg-slate-50 dark:border-slate-700 dark:bg-slate-950/60"
            }`}
          >
            <UploadCloud className="mx-auto h-8 w-8 text-cyan-600 dark:text-cyan-400" />
            <div className="mt-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              Drop <code className="font-mono">terraform show -json</code> Plan Here
            </div>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              Validates size, nesting depth, resource budget, and secret markers locally.
            </p>
            <label
              htmlFor="cloud-plan-file"
              className="mt-4 inline-flex cursor-pointer items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              <FileJson className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
              Select Plan JSON File
            </label>
            <input
              id="cloud-plan-file"
              type="file"
              accept=".json,application/json"
              className="sr-only"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void handlePlanFile(f);
              }}
            />
            {planText && (
              <div className="mt-3 font-mono text-[11px] text-emerald-700 dark:text-emerald-300">
                Loaded: {planName} ({planText.length.toLocaleString()} chars)
              </div>
            )}
          </div>

          <div>
            <label
              htmlFor="cloud-telemetry-file"
              className="block text-xs font-semibold text-slate-800 dark:text-slate-200"
            >
              Optional Synthetic CloudTrail / Config Telemetry JSON
            </label>
            <div className="mt-1.5 flex flex-wrap items-center gap-2">
              <input
                id="cloud-telemetry-file"
                type="file"
                accept=".json,application/json"
                className="block w-full text-xs text-slate-700 file:mr-3 file:rounded-md file:border file:border-slate-300 file:bg-slate-100 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-800 hover:file:bg-slate-200 dark:text-slate-200 dark:file:border-slate-700 dark:file:bg-slate-800 dark:file:text-slate-100"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void handleTelemetryFile(f);
                }}
              />
              {telemetryName && (
                <button
                  type="button"
                  onClick={() => {
                    setTelemetryName(null);
                    setTelemetryText("");
                  }}
                  className="text-[11px] text-rose-700 hover:underline dark:text-rose-300"
                >
                  Clear {telemetryName}
                </button>
              )}
            </div>
            <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400">
              Without telemetry, Engine 6 marks detection rows honestly as{" "}
              <code className="font-mono">NOT_EVALUATED</code>.
            </p>
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="rounded-md border border-rose-500/60 bg-rose-50 p-3 text-xs text-rose-900 dark:bg-rose-950/60 dark:text-rose-200"
            >
              <div className="flex items-center gap-2 font-semibold">
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>Validation / Submission Error</span>
              </div>
              <p className="mt-1 font-mono text-[11px]">{errorMsg}</p>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              disabled={!planText.trim() || submitting || isAuditor || needsLogin}
              onClick={() => void handlePreflightCheck()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Run Preflight Check
            </button>
            <button
              type="button"
              disabled={!planText.trim() || submitting || isAuditor || needsLogin}
              onClick={() => void handleAnalyzeSubmit()}
              className="inline-flex items-center gap-1.5 rounded-md bg-cyan-700 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-600 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {submitting ? "Running Pyodide Pipeline..." : "Submit & Run Local Job"}
            </button>
            {submitting && backendMode === "browser-native" && (
              <button
                type="button"
                onClick={cancelActiveJob}
                className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/60 px-3 py-2 text-xs font-medium text-rose-700 hover:bg-rose-50 dark:text-rose-300 dark:hover:bg-rose-950/40"
              >
                <Square className="h-3.5 w-3.5" />
                Cancel Job
              </button>
            )}
          </div>

          {preflight && (
            <div className="rounded-md border border-slate-300 bg-slate-50 p-3 text-xs dark:border-slate-700 dark:bg-slate-950">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Preflight Summary (Terraform v{preflight.terraform_version || "unknown"})
              </div>
              <div className="mt-2 grid grid-cols-2 gap-2 font-mono text-[11px] text-slate-700 dark:text-slate-300 sm:grid-cols-3">
                <div>Changes: {preflight.resource_changes_count}</div>
                <div>Assets: {preflight.assets_count}</div>
                <div>Identities: {preflight.identities_count}</div>
                <div>Network Nodes: {preflight.network_nodes_count}</div>
                <div>Redacted: {preflight.redacted_count}</div>
                <div>after_unknown: {preflight.unknown_count}</div>
              </div>
              <div className="mt-2 flex items-start gap-1.5 rounded bg-amber-500/15 p-2 text-[11px] text-amber-900 dark:text-amber-200">
                <FileWarning className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{preflight.secret_detection_notice}</span>
              </div>
            </div>
          )}
        </div>

        {/* Right: Genuine 13-Stage Execution Timeline */}
        <div className="rounded-lg border border-slate-300 bg-white p-5 dark:border-slate-700 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Execution Pipeline Stages ({liveStages.length})
          </h2>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
            Authentic Web Worker / runner timestamps streamed live during analysis and persisted per job.
          </p>

          {liveStages.length === 0 ? (
            <div className="mt-6 rounded-md border border-dashed border-slate-300 p-6 text-center text-xs text-slate-600 dark:border-slate-700 dark:text-slate-300">
              Submit a plan, load a bundled fixture, or inspect an existing job to view real stage-by-stage timing.
            </div>
          ) : (
            <ol className="mt-4 max-h-[520px] space-y-2 overflow-y-auto pr-1">
              {liveStages.map((st) => (
                <li
                  key={st.stageId}
                  className="rounded-md border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {st.status === "COMPLETED" ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                      ) : st.status === "FAILED" ? (
                        <AlertCircle className="h-4 w-4 text-rose-600 dark:text-rose-400" />
                      ) : (
                        <Clock className="h-4 w-4 animate-spin text-cyan-600 dark:text-cyan-400" />
                      )}
                      <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {st.order > 0 ? `${st.order}. ` : ""}
                        {st.label}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                      {st.durationMs !== undefined ? `${st.durationMs} ms` : st.status}
                    </span>
                  </div>
                  {st.summary && (
                    <p className="mt-1 pl-6 text-[11px] text-slate-600 dark:text-slate-300">
                      {st.summary}
                    </p>
                  )}
                  {st.error && (
                    <p className="mt-1 pl-6 font-mono text-[11px] text-rose-700 dark:text-rose-300">
                      {st.error}
                    </p>
                  )}
                </li>
              ))}
            </ol>
          )}
        </div>
      </div>
    </div>
  );
}
