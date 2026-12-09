import { create } from "zustand";
import { cloudRuntime, type RuntimeBackendMode } from "../services/runtimeBackend";
import type { PersistedBackupBundle } from "../services/contracts";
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
  signIn: (operatorId: string, password: string) => Promise<boolean>;
  signOut: () => Promise<void>;
  pushLiveStage: (ev: JobStageEvent) => void;
  resetLiveStages: (stages?: JobStageEvent[]) => void;
  cancelActiveJob: () => void;
  applyCompletedJobResult: (job: CloudJobRecord, bundle: AnalysisBundle) => void;
  openJob: (job: CloudJobRecord) => Promise<void>;
  runSimulation: (controlIds: string[]) => Promise<void>;
  setViewMode: (mode: "current" | "simulated") => void;
  exportActiveArtifact: (format: "json" | "manifest" | "summary" | "html") => Promise<void>;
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
      } catch (err) {
        set({ lastError: err instanceof Error ? err.message : String(err) });
      } finally {
        set({ bootstrapping: false });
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
      });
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
      if (!job) return;
      set({ busyAction: `Exporting ${format.toUpperCase()}...` });
      try {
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
        await cloudRuntime.clearAllBrowserData();
        set({
          activeJob: null,
          activeBundle: null,
          simulatedBundle: null,
          liveStages: [],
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
