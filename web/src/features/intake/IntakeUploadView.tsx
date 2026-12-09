import { useState, type DragEvent } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  FileJson,
  FileText,
  FileWarning,
  Lock,
  Play,
  Shield,
  ShieldCheck,
  Sparkles,
  Square,
  UploadCloud,
} from "lucide-react";
import { CloudApiError } from "../../api/cloudApi";
import { cloudRuntime } from "../../services/runtimeBackend";
import { useCloudStore } from "../../app/store";
import { SAMPLE_SYNTHETIC_TELEMETRY } from "../../shared/constants/corePinned";
import type { PreflightResult } from "../../shared/types/cloudTypes";
import {
  inspectUploadedPdf,
  MAX_PDF_INPUT_BYTES,
  type PdfInspectionResult,
} from "../../shared/utils/pdfPlanExtractor";
import { isExternalReportJsonText } from "../../shared/utils/reportVerification";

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
  const submitAndOpenPlan = useCloudStore((s) => s.submitAndOpenPlan);
  const importExternalReport = useCloudStore((s) => s.importExternalReport);
  const pushToast = useCloudStore((s) => s.pushToast);

  const [planName, setPlanName] = useState("plan.json");
  const [planText, setPlanText] = useState("");
  const [telemetryName, setTelemetryName] = useState<string | null>(null);
  const [telemetryText, setTelemetryText] = useState("");
  const [autoAnalyzeOnSelect, setAutoAnalyzeOnSelect] = useState<boolean>(
    typeof Worker !== "undefined",
  );
  const [preflight, setPreflight] = useState<PreflightResult | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [pdfInspection, setPdfInspection] = useState<PdfInspectionResult | null>(null);
  const [selectedReportFile, setSelectedReportFile] = useState<File | null>(null);
  const [selectedManifestFile, setSelectedManifestFile] = useState<File | null>(null);

  const isAuditor = requireAuth && operator?.role === "AUDITOR";
  const needsLogin = requireAuth && !operator;

  async function handlePlanFile(file: File): Promise<void> {
    setErrorMsg(null);
    setPreflight(null);
    setPdfInspection(null);

    const lower = file.name.toLowerCase();
    const isPdf = lower.endsWith(".pdf") || file.type === "application/pdf";
    const isJson = lower.endsWith(".json") || (file.type && file.type.includes("json"));

    if (!isPdf && !isJson) {
      const msg = `Unsupported file '${file.name}'. Upload a Terraform plan JSON (.json) or PDF (.pdf) file.`;
      setErrorMsg(msg);
      pushToast({ tone: "error", title: "Invalid file format", detail: msg });
      return;
    }

    if (file.size <= 0) {
      const msg = `File '${file.name}' is empty (0 bytes).`;
      setErrorMsg(msg);
      pushToast({ tone: "error", title: "Empty file", detail: msg });
      return;
    }

    const buf = new Uint8Array(await file.arrayBuffer());
    const hasPdfMagic =
      buf.length >= 5 &&
      buf[0] === 0x25 &&
      buf[1] === 0x50 &&
      buf[2] === 0x44 &&
      buf[3] === 0x46 &&
      buf[4] === 0x2d;

    if (isPdf || hasPdfMagic) {
      if (buf.byteLength > MAX_PDF_INPUT_BYTES) {
        const msg = `PDF '${file.name}' (${buf.byteLength.toLocaleString()} bytes) exceeds 10 MiB limit.`;
        setErrorMsg(msg);
        pushToast({ tone: "error", title: "File too large", detail: msg });
        return;
      }
      try {
        const res = await inspectUploadedPdf(file.name, buf);
        setPdfInspection(res);
        if (res.kind === "blastgraph_report_json" && res.jsonBytes) {
          pushToast({
            tone: "info",
            title: `Detected embedded BlastGraph report in ${file.name}`,
            detail: "Verifying integrity digest and opening interactive view...",
          });
          await importExternalReport(res.jsonBytes, null, file.name);
          return;
        }
        if (res.kind === "terraform_plan_json" && res.jsonText) {
          setPlanName(file.name);
          setPlanText(res.jsonText);
          pushToast({
            tone: "success",
            title: `Extracted Terraform JSON from ${file.name}`,
            detail: `${res.jsonText.length.toLocaleString()} chars (${res.pageCount} page(s)) ready for preflight & analysis.`,
          });
          if (autoAnalyzeOnSelect && !isAuditor && !needsLogin) {
            await submitPreparedPlan(res.jsonText, file.name);
          }
        } else {
          setPlanName(file.name);
          setPlanText("");
          pushToast({
            tone: "info",
            title: `Inspected PDF ${file.name}`,
            detail: `${res.pageCount} page(s), ${res.detectedResources.length} AWS resource ref(s) scanned.`,
          });
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Failed to inspect PDF file.";
        setErrorMsg(msg);
        pushToast({ tone: "error", title: "PDF inspection failed", detail: msg });
      }
      return;
    }

    const text = new TextDecoder("utf-8", { fatal: false }).decode(buf);
    if (isExternalReportJsonText(text)) {
      pushToast({
        tone: "info",
        title: `Detected BlastGraph report JSON (${file.name})`,
        detail: "Verifying RFC 8785 digest & opening interactive workspace...",
      });
      await importExternalReport(buf, null, file.name);
      return;
    }
    setPlanName(file.name);
    setPlanText(text);
    pushToast({ tone: "info", title: `Loaded ${file.name}`, detail: `${file.size} bytes ready for preflight.` });
    if (autoAnalyzeOnSelect && !isAuditor && !needsLogin) {
      await submitPreparedPlan(text, file.name);
    }
  }

  async function handleExternalReportImport(): Promise<void> {
    if (!selectedReportFile) {
      setErrorMsg("Select a BlastGraph report.json or report .pdf file first.");
      return;
    }
    setErrorMsg(null);
    let reportBytes: Uint8Array = new Uint8Array(await selectedReportFile.arrayBuffer());
    const lower = selectedReportFile.name.toLowerCase();
    if (
      lower.endsWith(".pdf") ||
      (reportBytes.length >= 5 && reportBytes[0] === 0x25 && reportBytes[1] === 0x50)
    ) {
      const pdfRes = await inspectUploadedPdf(selectedReportFile.name, reportBytes);
      if (!pdfRes.jsonBytes) {
        const msg = `PDF '${selectedReportFile.name}' did not contain an embedded BlastGraph report JSON payload.`;
        setErrorMsg(msg);
        pushToast({ tone: "error", title: "Report PDF missing JSON", detail: msg });
        return;
      }
      reportBytes = pdfRes.jsonBytes;
    }
    const manifestBytes = selectedManifestFile
      ? new Uint8Array(await selectedManifestFile.arrayBuffer())
      : null;
    await importExternalReport(reportBytes, manifestBytes, selectedReportFile.name);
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
      if (autoAnalyzeOnSelect && !isAuditor && !needsLogin) {
        await submitPreparedPlan(res.text, res.filename);
      }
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

  async function submitPreparedPlan(rawPlan: string, filename: string): Promise<void> {
    if (!rawPlan.trim()) {
      setErrorMsg("Select or paste a Terraform plan JSON file first.");
      return;
    }
    setErrorMsg(null);
    resetLiveStages([]);
    setSubmitting(true);
    try {
      await submitAndOpenPlan({
        planText: rawPlan,
        filename,
        telemetryText: telemetryText.trim() ? telemetryText : null,
        targetSection: "graph",
      });
      const latestErr = useCloudStore.getState().lastError;
      if (latestErr) setErrorMsg(latestErr);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleAnalyzeSubmit(): Promise<void> {
    await submitPreparedPlan(planText, planName);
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

      {/* Guided 5-Step Workflow Banner */}
      <div className="obsidian-panel rounded-lg border p-3.5 text-xs">
        <div className="font-semibold text-slate-900 dark:text-slate-100">
          Workflow:{" "}
          <span className="font-normal text-slate-600 dark:text-slate-300">
            1. Save Terraform JSON plan (or PDF) → 2. Offline preflight &amp; redaction → 3. Watch live stages → 4. Inspect graph, IAM, VPC &amp; remediation → 5. Verify &amp; export
          </span>
        </div>
        <div className="mt-2">
          <code className="inline-block max-w-full rounded border border-slate-300 bg-slate-100 px-2.5 py-1 font-mono text-[11px] break-all text-cyan-800 dark:border-slate-800 dark:bg-slate-950 dark:text-cyan-300">
            terraform plan -out=tfplan &amp;&amp; terraform show -json tfplan &gt; plan.json
          </code>
        </div>
      </div>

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
              Drop <code className="font-mono">terraform show -json</code> or <code className="font-mono">.pdf</code> Plan Here
            </div>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              Accepts <code className="font-mono">.json</code> (max 5 MiB) or{" "}
              <code className="font-mono">.pdf</code> (max 10 MiB); extracts embedded Terraform plan JSON locally.
            </p>
            <label
              htmlFor="cloud-plan-file"
              className="mt-4 inline-flex cursor-pointer items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              <FileJson className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
              Select Plan File (.json / .pdf)
            </label>
            <input
              id="cloud-plan-file"
              type="file"
              accept=".json,.pdf,application/json,application/pdf"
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
              <button
                type="button"
                onClick={() => {
                  setTelemetryName("sample_synthetic_telemetry.json");
                  setTelemetryText(JSON.stringify(SAMPLE_SYNTHETIC_TELEMETRY, null, 2));
                  pushToast({
                    tone: "info",
                    title: "Loaded sample synthetic telemetry",
                    detail: "Engine 6 will evaluate CloudTrail + Flow Log coverage on submit.",
                  });
                }}
                className="rounded border border-cyan-600/40 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-semibold text-cyan-800 hover:bg-cyan-500/20 dark:text-cyan-300"
              >
                Load Synthetic Sample Telemetry
              </button>
              {telemetryName && (
                <span className="font-mono text-[11px] text-emerald-700 dark:text-emerald-300">
                  Active: {telemetryName}
                </span>
              )}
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
            <label className="mt-2.5 flex cursor-pointer items-center gap-2 text-xs text-slate-700 dark:text-slate-200">
              <input
                type="checkbox"
                checked={autoAnalyzeOnSelect}
                onChange={(e) => setAutoAnalyzeOnSelect(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-slate-400 text-cyan-600 focus:ring-cyan-500"
              />
              <span>Auto-analyze immediately when dropping a file or clicking a scenario</span>
            </label>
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

          {pdfInspection && pdfInspection.kind !== "terraform_plan_json" && (
            <div
              aria-label="Uploaded PDF document inspection"
              className="space-y-2 rounded-md border border-sky-500/50 bg-sky-50/70 p-3 text-xs dark:border-sky-500/40 dark:bg-slate-950"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-sky-900 dark:text-sky-200">
                  <FileText className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                  PDF Inspected: {pdfInspection.filename}
                </span>
                <span className="rounded border border-sky-600/35 bg-sky-500/15 px-2 py-0.5 font-mono text-[10px] font-bold text-sky-800 dark:text-sky-300">
                  {pdfInspection.kind === "blastgraph_report_json"
                    ? "EMBEDDED_REPORT_JSON"
                    : "PDF_TEXT_INSPECTED"}
                </span>
              </div>
              <div className="grid grid-cols-3 gap-2 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                <div>PDF v{pdfInspection.pdfVersion}</div>
                <div>Pages: {pdfInspection.pageCount}</div>
                <div>Streams: {pdfInspection.decodedStreamCount}/{pdfInspection.streamCount}</div>
              </div>
              <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
                <span className="rounded bg-slate-200 px-2 py-0.5 text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                  AWS refs: {pdfInspection.detectedResources.length}
                </span>
                <span className="rounded bg-slate-200 px-2 py-0.5 text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                  CIDRs: {pdfInspection.detectedCidrs.length}
                </span>
                <span className="rounded bg-slate-200 px-2 py-0.5 text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                  IAM signals: {pdfInspection.detectedIamSignals.length}
                </span>
              </div>
              {pdfInspection.detectedResources.length > 0 && (
                <div className="font-mono text-[11px] text-cyan-800 dark:text-cyan-300">
                  Detected resources: {pdfInspection.detectedResources.slice(0, 8).join(", ")}
                </div>
              )}
              {pdfInspection.kind === "blastgraph_report_json" && pdfInspection.jsonBytes ? (
                <button
                  type="button"
                  onClick={() => void importExternalReport(pdfInspection.jsonBytes!, null, pdfInspection.filename)}
                  className="w-full rounded-md bg-cyan-700 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600"
                >
                  Open Extracted BlastGraph Report
                </button>
              ) : (
                <>
                  <p className="text-[11px] text-slate-700 dark:text-slate-300">
                    Readable PDF text inspected without an embedded <code className="font-mono">terraform show -json</code> payload. Engines 1–7 require structured Terraform plan JSON to model attack paths honestly.
                  </p>
                  {pdfInspection.extractedText && (
                    <pre className="max-h-32 overflow-auto rounded border border-slate-300 bg-white p-2 font-mono text-[10px] text-slate-800 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200">
                      {pdfInspection.extractedText.slice(0, 2000)}
                    </pre>
                  )}
                </>
              )}
            </div>
          )}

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

      {/* External Report + Manifest WebCrypto SHA-256 Verifier */}
      <div className="obsidian-panel rounded-lg border p-5">
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Import &amp; Verify External BlastGraph Report + Manifest
          </h2>
        </div>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
          Inspect any exported <code className="font-mono">report.json</code> (or report PDF) from CLI, SQLite server, or Mode 2 AWS S3, and verify its RFC 8785 SHA-256 checksum locally via WebCrypto against <code className="font-mono">manifest.json</code>.
        </p>

        <div className="mt-4 grid grid-cols-1 gap-4 text-xs md:grid-cols-3 md:items-end">
          <div>
            <label htmlFor="ext-report-file" className="block font-medium text-slate-700 dark:text-slate-200">
              1. Report File (.json / .pdf)
            </label>
            <div className="mt-1.5 flex items-center gap-2">
              <input
                id="ext-report-file"
                type="file"
                accept=".json,.pdf,application/json,application/pdf"
                className="sr-only"
                onChange={(e) => setSelectedReportFile(e.target.files?.[0] ?? null)}
              />
              <label
                htmlFor="ext-report-file"
                className="inline-flex cursor-pointer items-center rounded border border-slate-300 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-200 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
              >
                Select report (.json / .pdf)
              </label>
              <span className="truncate font-mono text-[11px] text-slate-600 dark:text-slate-300">
                {selectedReportFile ? selectedReportFile.name : "None selected"}
              </span>
            </div>
          </div>

          <div>
            <label htmlFor="ext-manifest-file" className="block font-medium text-slate-700 dark:text-slate-200">
              2. Optional Manifest (manifest.json)
            </label>
            <div className="mt-1.5 flex items-center gap-2">
              <input
                id="ext-manifest-file"
                type="file"
                accept=".json,application/json"
                className="sr-only"
                onChange={(e) => setSelectedManifestFile(e.target.files?.[0] ?? null)}
              />
              <label
                htmlFor="ext-manifest-file"
                className="inline-flex cursor-pointer items-center rounded border border-slate-300 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-200 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
              >
                Select manifest.json
              </label>
              <span className="truncate font-mono text-[11px] text-slate-600 dark:text-slate-300">
                {selectedManifestFile ? selectedManifestFile.name : "Optional"}
              </span>
            </div>
          </div>

          <div>
            <button
              type="button"
              disabled={!selectedReportFile || submitting}
              onClick={() => void handleExternalReportImport()}
              className="w-full rounded-md bg-cyan-700 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-600 disabled:cursor-not-allowed disabled:opacity-50"
            >
              Verify SHA-256 &amp; Open Report
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
