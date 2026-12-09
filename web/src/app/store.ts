import { create } from "zustand";
import { cloudRuntime, type RuntimeBackendMode } from "../services/runtimeBackend";
import { buildBrowserCloudHtmlReport } from "../services/browserHtmlExporter";
import type { PersistedBackupBundle } from "../services/contracts";
import { SAMPLE_SYNTHETIC_TELEMETRY } from "../shared/constants/corePinned";
import { verifyExternalReportImport } from "../shared/utils/reportVerification";
import type {
  AnalysisBundle,
  AuditEventRecord,
  CloudDashboardMetrics,
  CloudHealthResponse,
  CloudJobRecord,
  CloudOperatorSession,
  JobStageEvent,
} from "../shared/types/cloudTypes";

export type CloudSection =
  | "dashboard"
  | "intake"
  | "jobs"
  | "graph"
  | "findings"
  | "iam"
  | "vpc"
  | "detection"
  | "remediation"
  | "evidence"
  | "settings";

export type LayerFilter = "CONFIRMED_IN_MODEL" | "POTENTIAL" | "INDETERMINATE" | "IAM" | "VPC";

export interface NodePosition {
  x: number;
  y: number;
  width?: number;
  height?: number;
}

export interface ToastNotice {
  id: string;
  tone: "success" | "info" | "warning" | "error";
  title: string;
  detail?: string;
}

const SESSION_TOKEN_KEY = "blastgraph_cloud_session_token";
const AUTO_DEMO_SKIP_KEY = "blastgraph_skip_auto_demo";

function readInitialToken(): string | null {
  try {
    return typeof window !== "undefined" ? window.sessionStorage.getItem(SESSION_TOKEN_KEY) : null;
  } catch {
    return null;
  }
}

function writeSessionToken(token: string | null): void {
  try {
    if (typeof window === "undefined") return;
    if (token) {
      window.sessionStorage.setItem(SESSION_TOKEN_KEY, token);
    } else {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
    }
  } catch {
    // Ignore storage restrictions in headless test environments
  }
}

export function triggerBlobDownload(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function mergeStage(existing: JobStageEvent[], incoming: JobStageEvent): JobStageEvent[] {
  const idx = existing.findIndex((s) => s.stageId === incoming.stageId);
  const next = [...existing];
  if (idx >= 0) next[idx] = incoming;
  else next.push(incoming);
  return next.sort((a, b) => a.order - b.order);
}

interface CloudWorkbenchState {
  theme: "dark" | "light";
  backendMode: RuntimeBackendMode;
  activeSection: CloudSection;
  health: CloudHealthResponse | null;
  authToken: string | null;
  requireAuth: boolean;
  operator: CloudOperatorSession | null;
  bootstrapping: boolean;
  busyAction: string | null;
  lastError: string | null;
  autoDemoRunning: boolean;
  autoDemoNotice: string | null;

  dashboardMetrics: CloudDashboardMetrics | null;
  recentJobs: CloudJobRecord[];
  jobs: CloudJobRecord[];
  jobStateFilter: string;
  jobSearchQuery: string;
  auditEvents: AuditEventRecord[];
  liveStages: JobStageEvent[];

  activeJob: CloudJobRecord | null;
  activeBundle: AnalysisBundle | null;
  simulatedBundle: AnalysisBundle | null;
  viewMode: "current" | "simulated";
  selectedControlIds: string[];
  importedHashStatus: "NONE" | "VERIFIED" | "UNVERIFIED_NO_MANIFEST" | "HASH_MISMATCH";
  importedStatusNote: string | null;

  selectedPathId: string | null;
  playbackStepIndex: number;
  isPlayingPath: boolean;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  selectedFindingId: string | null;
  activeStepEdgeId: string | null;
  layoutDirection: "LR" | "TB";
  activeFilters: Record<LayerFilter, boolean>;
  measuredSizes: Record<string, { width: number; height: number }>;
  frozenPositions: Record<string, NodePosition> | null;
  toasts: ToastNotice[];

  toggleTheme: () => void;
  setActiveSection: (section: CloudSection) => void;
  setJobFilters: (stateFilter: string, query: string) => void;
  pushToast: (toast: Omit<ToastNotice, "id">) => void;
  dismissToast: (id: string) => void;

  bootstrap: () => Promise<void>;
  refreshWorkspaceData: () => Promise<void>;
  runAutoBaselineDemo: () => Promise<void>;
  submitAndOpenPlan: (params: {
    planText: string;
    filename: string;
    telemetryText?: string | null;
    targetSection?: CloudSection | null;
  }) => Promise<boolean>;
  signIn: (operatorId: string, password: string) => Promise<boolean>;
  signOut: () => Promise<void>;
  pushLiveStage: (ev: JobStageEvent) => void;
  resetLiveStages: (stages?: JobStageEvent[]) => void;
  cancelActiveJob: () => void;
  applyCompletedJobResult: (job: CloudJobRecord, bundle: AnalysisBundle) => void;
  importExternalReport: (
    reportBytes: Uint8Array,
    manifestBytes?: Uint8Array | null,
    sourceLabel?: string,
  ) => Promise<void>;
  openJob: (job: CloudJobRecord) => Promise<void>;
  runSimulation: (controlIds: string[]) => Promise<void>;
  setViewMode: (mode: "current" | "simulated") => void;
  exportActiveArtifact: (format: "json" | "manifest" | "summary" | "html" | "svg") => Promise<void>;
  triggerCleanup: () => Promise<void>;
  exportBackupBundle: () => Promise<void>;
  importBackupBundle: (rawJson: string) => Promise<void>;
  clearLocalWorkspace: () => Promise<void>;

  selectPath: (pathId: string | null) => void;
  setPlaybackStep: (step: number) => void;
  setIsPlayingPath: (playing: boolean) => void;
  selectNode: (nodeId: string | null) => void;
  selectEdge: (edgeId: string | null) => void;
  selectFinding: (findingId: string | null) => void;
  setActiveStepEdge: (edgeId: string | null) => void;
  toggleFilter: (filter: LayerFilter) => void;
  setLayoutDirection: (dir: "LR" | "TB") => void;
  updateMeasuredSizes: (sizes: Record<string, { width: number; height: number }>) => void;
  setFrozenPositions: (pos: Record<string, NodePosition> | null) => void;
}

export const useCloudStore = create<CloudWorkbenchState>((set, get) => {
  cloudRuntime.setToastSink((tone, title, detail) => get().pushToast({ tone, title, detail }));

  return {
    theme: "dark",
    backendMode: "browser-native",
    activeSection: "dashboard",
    health: null,
    authToken: readInitialToken(),
    requireAuth: false,
    operator: null,
    bootstrapping: true,
    busyAction: null,
    lastError: null,
    autoDemoRunning: false,
    autoDemoNotice: null,

    dashboardMetrics: null,
    recentJobs: [],
    jobs: [],
    jobStateFilter: "ALL",
    jobSearchQuery: "",
    auditEvents: [],
    liveStages: [],

    activeJob: null,
    activeBundle: null,
    simulatedBundle: null,
    viewMode: "current",
    selectedControlIds: [],
    importedHashStatus: "NONE",
    importedStatusNote: null,

    selectedPathId: null,
    playbackStepIndex: 0,
    isPlayingPath: false,
    selectedNodeId: null,
    selectedEdgeId: null,
    selectedFindingId: null,
    activeStepEdgeId: null,
    layoutDirection: "LR",
    activeFilters: {
      CONFIRMED_IN_MODEL: true,
      POTENTIAL: true,
      INDETERMINATE: true,
      IAM: true,
      VPC: true,
    },
    measuredSizes: {},
    frozenPositions: null,
    toasts: [],

    toggleTheme: () => {
      set((s) => {
        const next = s.theme === "dark" ? "light" : "dark";
        if (typeof document !== "undefined") {
          document.documentElement.classList.toggle("dark", next === "dark");
        }
        return { theme: next };
      });
    },

    setActiveSection: (section) => set({ activeSection: section }),

    setJobFilters: (stateFilter, query) =>
      set({ jobStateFilter: stateFilter, jobSearchQuery: query }),

    pushToast: (toast) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      set((s) => ({ toasts: [...s.toasts.slice(-1), { ...toast, id }] }));
      if (typeof window !== "undefined") {
        window.setTimeout(() => {
          get().dismissToast(id);
        }, 3200);
      }
    },

    dismissToast: (id) =>
      set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),

    pushLiveStage: (ev) =>
      set((s) => ({ liveStages: mergeStage(s.liveStages, ev) })),

    resetLiveStages: (stages = []) => set({ liveStages: stages }),

    cancelActiveJob: () => {
      cloudRuntime.cancelActiveJob();
      set({ busyAction: null });
      get().pushToast({
        tone: "warning",
        title: "Analysis job cancelled",
        detail: "Worker reset cleanly cleanly without corrupting workspace storage.",
      });
    },

    bootstrap: async () => {
      set({ bootstrapping: true, lastError: null });
      try {
        const boot = await cloudRuntime.bootstrap();
        const token = get().authToken;
        if (token && !boot.validToken) {
          writeSessionToken(null);
        }
        set({
          backendMode: boot.backendMode,
          health: boot.health,
          requireAuth: boot.requireAuth,
          operator: boot.operator,
          authToken: boot.validToken ? token : null,
        });
        await get().refreshWorkspaceData();
        if (!get().activeBundle) {
          const latestCompleted =
            get().jobs.find((j) => j.state === "COMPLETED") ??
            get().recentJobs.find((j) => j.state === "COMPLETED");
          if (latestCompleted) {
            try {
              const { bundle } = await cloudRuntime.fetchJobReport(
                latestCompleted.upload_id,
                get().authToken,
              );
              if (!get().activeBundle) {
                get().applyCompletedJobResult(latestCompleted, bundle);
              }
            } catch {
              // Ignore passive hydration failure; manual inspect remains available
            }
          } else if (
            boot.backendMode === "browser-native" &&
            !boot.requireAuth &&
            typeof Worker !== "undefined" &&
            window.sessionStorage?.getItem(AUTO_DEMO_SKIP_KEY) !== "1"
          ) {
            void get().runAutoBaselineDemo();
          }
        }
      } catch (err) {
        set({ lastError: err instanceof Error ? err.message : String(err) });
      } finally {
        set({ bootstrapping: false });
      }
    },

    runAutoBaselineDemo: async () => {
      if (get().autoDemoRunning) return;
      set({
        autoDemoRunning: true,
        autoDemoNotice:
          "Booting Pyodide WASM engine & auto-analyzing bundled baseline (scenario_1_bastion_to_rds.json)...",
        liveStages: [],
      });
      try {
        const sample = await cloudRuntime.loadBundledSamplePlan("scenario_1_bastion_to_rds.json");
        if (get().activeBundle) {
          set({ autoDemoNotice: null });
          return;
        }
        const res = await cloudRuntime.submitAnalysisJob(
          {
            planText: sample.text,
            filename: sample.filename,
            telemetryText: JSON.stringify(SAMPLE_SYNTHETIC_TELEMETRY, null, 2),
          },
          get().authToken,
          (ev) => get().pushLiveStage(ev),
        );
        if (!get().activeBundle) {
          get().applyCompletedJobResult(res.job, res.bundle);
        }
        await get().refreshWorkspaceData();
        set({
          autoDemoNotice:
            "Baseline demo auto-analyzed locally via Pyodide + Engine 6 synthetic telemetry (scenario_1_bastion_to_rds.json). Drop any Terraform .json/.pdf or exported report to analyze your own architecture.",
        });
      } catch {
        set({ autoDemoNotice: null });
      } finally {
        set({ autoDemoRunning: false });
      }
    },

    submitAndOpenPlan: async ({
      planText,
      filename,
      telemetryText = null,
      targetSection = "graph",
    }) => {
      try {
        window.sessionStorage?.removeItem(AUTO_DEMO_SKIP_KEY);
      } catch {
        // Ignore sessionStorage restrictions
      }
      set({ lastError: null, autoDemoNotice: null, liveStages: [] });
      try {
        const res = await cloudRuntime.submitAnalysisJob(
          {
            planText,
            filename,
            telemetryText: telemetryText?.trim() ? telemetryText : null,
          },
          get().authToken,
          (ev) => get().pushLiveStage(ev),
        );
        get().applyCompletedJobResult(res.job, res.bundle);
        await get().refreshWorkspaceData();
        get().pushToast({
          tone: "success",
          title: `Analysis complete (${res.upload_id.slice(0, 8)}…)`,
          detail: `${res.bundle.summary.total_findings} findings · ${res.bundle.summary.confirmed_path_count ?? 0} confirmed paths`,
        });
        if (targetSection) {
          set({ activeSection: targetSection });
        }
        return true;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        set({ lastError: msg });
        get().pushToast({ tone: "error", title: "Analysis job failed", detail: msg });
        await get().refreshWorkspaceData();
        return false;
      }
    },

    refreshWorkspaceData: async () => {
      const { authToken, requireAuth, operator, jobStateFilter, jobSearchQuery } = get();
      if (requireAuth && !operator) {
        set({ dashboardMetrics: null, recentJobs: [], jobs: [], auditEvents: [] });
        return;
      }
      try {
        const [dashRes, jobsRes, auditRes] = await Promise.all([
          cloudRuntime.fetchDashboard(authToken),
          cloudRuntime.fetchJobs(authToken, { limit: 100, state: jobStateFilter, q: jobSearchQuery }),
          cloudRuntime.fetchAuditEvents(authToken, 80),
        ]);
        set({
          dashboardMetrics: dashRes.metrics,
          recentJobs: dashRes.recent_jobs,
          jobs: jobsRes.jobs,
          auditEvents: auditRes.events,
          lastError: null,
        });
      } catch (err) {
        set({ lastError: err instanceof Error ? err.message : String(err) });
      }
    },

    signIn: async (operatorId, password) => {
      set({ busyAction: "Signing in..." });
      try {
        const res = await cloudRuntime.login(operatorId, password);
        writeSessionToken(res.token);
        set({ authToken: res.token, operator: res.operator, lastError: null });
        get().pushToast({
          tone: "success",
          title: `Signed in as ${res.operator.operator_id}`,
          detail: `Role: ${res.operator.role} (${res.operator.mode})`,
        });
        await get().refreshWorkspaceData();
        return true;
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Authentication failed.";
        get().pushToast({ tone: "error", title: "Sign-in denied", detail: msg });
        return false;
      } finally {
        set({ busyAction: null });
      }
    },

    signOut: async () => {
      const token = get().authToken;
      try {
        await cloudRuntime.logout(token);
      } catch {
        // Ignore
      }
      writeSessionToken(null);
      set({ authToken: null, operator: null });
      get().pushToast({ tone: "info", title: "Signed out of local session" });
      await get().refreshWorkspaceData();
    },

    applyCompletedJobResult: (job, bundle) => {
      const defaultControls = (bundle.report.remediation?.selected_control_ids ?? []) as string[];
      const firstPath = bundle.report.graph.paths[0]?.path_id ?? null;
      set({
        activeJob: job,
        activeBundle: bundle,
        simulatedBundle: null,
        viewMode: "current",
        selectedControlIds: defaultControls,
        selectedPathId: firstPath,
        selectedNodeId: null,
        selectedEdgeId: null,
        selectedFindingId: bundle.report.findings[0]?.finding_id ?? null,
        frozenPositions: null,
        measuredSizes: {},
        liveStages: job.stages ?? [],
        importedHashStatus: job.upload_id.startsWith("external-") ? get().importedHashStatus : "NONE",
        importedStatusNote: job.upload_id.startsWith("external-") ? get().importedStatusNote : null,
      });
    },

    importExternalReport: async (reportBytes, manifestBytes, sourceLabel = "external-report.json") => {
      set({ busyAction: "Verifying report SHA-256..." });
      try {
        const res = await verifyExternalReportImport(reportBytes, manifestBytes);
        const nowEpoch = Math.floor(Date.now() / 1000);
        const syntheticJob: CloudJobRecord = {
          upload_id: `external-${nowEpoch}`,
          filename: sourceLabel,
          mode: res.bundle.summary.mode === "SIMULATED" ? "OFFLINE" : (get().health?.mode ?? "OFFLINE"),
          operator_id: get().operator?.operator_id ?? "local-import",
          state: "COMPLETED",
          error_code: null,
          safe_reason: null,
          input_sha256: res.bundle.manifest.input_sha256,
          report_sha256: res.bundle.manifest.report_sha256,
          report_prefix: "external://imported-report",
          summary: res.bundle.summary,
          stages: [],
          created_at: nowEpoch,
          updated_at: nowEpoch,
          last_event_time_ms: nowEpoch * 1000,
          expires_at: nowEpoch + 604800,
        };
        set({
          importedHashStatus: res.hashStatus,
          importedStatusNote: res.statusMessage,
        });
        get().applyCompletedJobResult(syntheticJob, res.bundle);
        set({ activeSection: "graph" });
        get().pushToast({
          tone:
            res.hashStatus === "VERIFIED"
              ? "success"
              : res.hashStatus === "HASH_MISMATCH"
                ? "error"
                : "warning",
          title: `Report Imported (${res.hashStatus})`,
          detail: res.statusMessage,
        });
      } catch (err) {
        get().pushToast({
          tone: "error",
          title: "Report import failed",
          detail: err instanceof Error ? err.message : String(err),
        });
      } finally {
        set({ busyAction: null });
      }
    },

    openJob: async (job) => {
      if (job.state !== "COMPLETED") {
        set({
          activeJob: job,
          activeBundle: null,
          liveStages: job.stages ?? [],
          activeSection: "intake",
        });
        return;
      }
      set({ busyAction: `Loading report ${job.upload_id}...` });
      try {
        const { bundle } = await cloudRuntime.fetchJobReport(job.upload_id, get().authToken);
        get().applyCompletedJobResult(job, bundle);
        set({ activeSection: "graph" });
        get().pushToast({
          tone: "info",
          title: `Loaded ${job.filename}`,
          detail: `${bundle.summary.total_findings} findings, ${bundle.summary.confirmed_path_count ?? 0} confirmed path(s)`,
        });
      } catch (err) {
        get().pushToast({
          tone: "error",
          title: "Failed to load job report",
          detail: err instanceof Error ? err.message : String(err),
        });
      } finally {
        set({ busyAction: null });
      }
    },

    runSimulation: async (controlIds) => {
      const job = get().activeJob;
      if (!job) return;
      set({ busyAction: "Simulating selected controls..." });
      try {
        const { bundle } = await cloudRuntime.simulateJobControls(
          job.upload_id,
          controlIds,
          get().authToken,
        );
        set({
          simulatedBundle: bundle,
          selectedControlIds: controlIds,
          viewMode: "simulated",
        });
        get().pushToast({
          tone: "success",
          title: "Remediation simulation complete",
          detail: `Broken paths: ${bundle.report.remediation.broken_path_ids.length}, Residual: ${bundle.report.remediation.residual_path_ids.length}`,
        });
      } catch (err) {
        get().pushToast({
          tone: "error",
          title: "Simulation failed",
          detail: err instanceof Error ? err.message : String(err),
        });
      } finally {
        set({ busyAction: null });
      }
    },

    setViewMode: (mode) => set({ viewMode: mode }),

    exportActiveArtifact: async (format) => {
      const job = get().activeJob;
      const bundle = get().activeBundle;
      if (!bundle && !job) return;
      if (format === "svg") {
        const svgEl =
          typeof document !== "undefined"
            ? document.querySelector("#blastgraph-canvas-wrapper svg.react-flow__edges")
            : null;
        const label = job?.filename ?? "blastgraph";
        const sha = bundle?.manifest.report_sha256.slice(0, 12) ?? "offline";
        const serialized = svgEl
          ? new XMLSerializer().serializeToString(svgEl)
          : `<svg xmlns="http://www.w3.org/2000/svg" width="640" height="80"><text x="16" y="40">BlastGraph ${label} (${sha})</text></svg>`;
        const blob = new Blob([serialized], { type: "image/svg+xml;charset=utf-8" });
        const fname = `${job?.upload_id ?? "blastgraph"}-topology.svg`;
        triggerBlobDownload(fname, blob);
        get().pushToast({ tone: "success", title: `Downloaded ${fname}`, detail: "Vector topology exported." });
        return;
      }
      if (!job) return;
      set({ busyAction: `Exporting ${format.toUpperCase()}...` });
      try {
        if (job.upload_id.startsWith("external-") && bundle) {
          let blob: Blob;
          let fname = `${job.upload_id}-report.json`;
          if (format === "html") {
            const html = buildBrowserCloudHtmlReport(bundle, {
              uploadId: job.upload_id,
              filename: job.filename,
              mode: job.mode,
              runtimeLabel: "Imported Report Verification",
            });
            blob = new Blob([html], { type: "text/html;charset=utf-8" });
            fname = `${job.upload_id}-report.html`;
          } else if (format === "manifest") {
            blob = new Blob([JSON.stringify(bundle.manifest, null, 2)], { type: "application/json" });
            fname = `${job.upload_id}-manifest.json`;
          } else if (format === "summary") {
            blob = new Blob([JSON.stringify(bundle.summary, null, 2)], { type: "application/json" });
            fname = `${job.upload_id}-report-summary.json`;
          } else {
            blob = new Blob([JSON.stringify(bundle.report, null, 2)], { type: "application/json" });
          }
          triggerBlobDownload(fname, blob);
          get().pushToast({ tone: "success", title: `Downloaded ${fname}`, detail: "Exported from active workspace." });
          return;
        }
        const file = await cloudRuntime.downloadJobArtifact(job.upload_id, format, get().authToken);
        triggerBlobDownload(file.filename, file.blob);
        get().pushToast({
          tone: "success",
          title: `Downloaded ${file.filename}`,
          detail: `Verified artifact persisted under ${job.report_prefix ?? "reports/"}`,
        });
      } catch (err) {
        get().pushToast({
          tone: "error",
          title: "Export failed",
          detail: err instanceof Error ? err.message : String(err),
        });
      } finally {
        set({ busyAction: null });
      }
    },

    triggerCleanup: async () => {
      set({ busyAction: "Purging expired local jobs..." });
      try {
        const res = await cloudRuntime.runRetentionCleanup(get().authToken);
        get().pushToast({
          tone: "success",
          title: "Retention cleanup finished",
          detail: `Purged ${res.purged_count} expired upload(s) and artifacts.`,
        });
        await get().refreshWorkspaceData();
      } catch (err) {
        get().pushToast({
          tone: "error",
          title: "Cleanup denied or failed",
          detail: err instanceof Error ? err.message : String(err),
        });
      } finally {
        set({ busyAction: null });
      }
    },

    exportBackupBundle: async () => {
      set({ busyAction: "Exporting workspace backup..." });
      try {
        const backup = await cloudRuntime.exportWorkspaceBackup();
        const blob = new Blob([JSON.stringify(backup, null, 2)], { type: "application/json" });
        const fname = `blastgraph-cloud-workspace-backup-${new Date().toISOString().slice(0, 10)}.json`;
        triggerBlobDownload(fname, blob);
        get().pushToast({
          tone: "success",
          title: `Exported ${backup.jobs.length} persisted job(s)`,
          detail: fname,
        });
      } catch (err) {
        get().pushToast({
          tone: "error",
          title: "Backup export failed",
          detail: err instanceof Error ? err.message : String(err),
        });
      } finally {
        set({ busyAction: null });
      }
    },

    importBackupBundle: async (rawJson) => {
      set({ busyAction: "Restoring workspace backup..." });
      try {
        const parsed = JSON.parse(rawJson) as PersistedBackupBundle;
        const res = await cloudRuntime.importWorkspaceBackup(parsed);
        await get().refreshWorkspaceData();
        get().pushToast({
          tone: "success",
          title: `Restored ${res.importedJobs} job(s)`,
          detail: "IndexedDB history and reports synchronized.",
        });
      } catch (err) {
        get().pushToast({
          tone: "error",
          title: "Restore failed",
          detail: err instanceof Error ? err.message : String(err),
        });
      } finally {
        set({ busyAction: null });
      }
    },

    clearLocalWorkspace: async () => {
      set({ busyAction: "Clearing local workspace data..." });
      try {
        try {
          window.sessionStorage?.setItem(AUTO_DEMO_SKIP_KEY, "1");
        } catch {
          // Ignore sessionStorage restrictions
        }
        await cloudRuntime.clearAllBrowserData();
        set({
          activeJob: null,
          activeBundle: null,
          simulatedBundle: null,
          liveStages: [],
          autoDemoNotice: null,
        });
        await get().refreshWorkspaceData();
        get().pushToast({
          tone: "info",
          title: "Cleared all local IndexedDB workspace data",
        });
      } catch (err) {
        get().pushToast({
          tone: "error",
          title: "Clear data failed",
          detail: err instanceof Error ? err.message : String(err),
        });
      } finally {
        set({ busyAction: null });
      }
    },

    selectPath: (pathId) =>
      set({ selectedPathId: pathId, playbackStepIndex: 0, isPlayingPath: false, activeStepEdgeId: null }),
    setPlaybackStep: (step) => set({ playbackStepIndex: step }),
    setIsPlayingPath: (playing) => set({ isPlayingPath: playing }),
    selectNode: (nodeId) => set({ selectedNodeId: nodeId, selectedEdgeId: null }),
    selectEdge: (edgeId) => set({ selectedEdgeId: edgeId, selectedNodeId: null }),
    selectFinding: (findingId) => set({ selectedFindingId: findingId }),
    setActiveStepEdge: (edgeId) => set({ activeStepEdgeId: edgeId }),
    toggleFilter: (filter) =>
      set((s) => ({
        activeFilters: { ...s.activeFilters, [filter]: !s.activeFilters[filter] },
        frozenPositions: null,
      })),
    setLayoutDirection: (dir) =>
      set({ layoutDirection: dir, frozenPositions: null, measuredSizes: {} }),
    updateMeasuredSizes: (sizes) => set({ measuredSizes: sizes }),
    setFrozenPositions: (pos) => set({ frozenPositions: pos }),
  };
});
