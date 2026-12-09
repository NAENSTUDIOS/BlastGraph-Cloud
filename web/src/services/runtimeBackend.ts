import {
  CloudApiError,
  downloadJobArtifact,
  fetchAuditEvents,
  fetchAuthSession,
  fetchDashboard,
  fetchHealth,
  fetchJobReport,
  fetchJobs,
  loginOperator,
  logoutOperator,
  runPreflight,
  runRetentionCleanup,
  simulateJobControls,
  submitAnalysisJob,
} from "../api/cloudApi";
import type {
  AnalysisBundle,
  AuditEventRecord,
  CloudDashboardMetrics,
  CloudHealthResponse,
  CloudJobRecord,
  CloudOperatingMode,
  CloudOperatorSession,
  JobStageEvent,
  PreflightResult,
} from "../shared/types/cloudTypes";
import {
  BrowserAlertNotifier,
  BrowserConfigService,
  BrowserPlanReader,
  PyodideJobExecutor,
  resolveWebAssetBaseUrl,
} from "./browserAdapters";
import type { PersistedBackupBundle } from "./contracts";
import { currentMonthPk, IndexedDbPersistenceAdapter } from "./indexedDbPersistence";

export type RuntimeBackendMode = "browser-native" | "loopback-server";

const textEncoder = new TextEncoder();

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  if (typeof crypto !== "undefined" && crypto.subtle) {
    const digest = await crypto.subtle.digest("SHA-256", bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  return "0".repeat(64);
}

function makeUuid(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `bg-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

class CloudRuntimeCoordinator {
  private mode: RuntimeBackendMode = "browser-native";
  private readonly executor = new PyodideJobExecutor();
  private readonly planReader = new BrowserPlanReader(this.executor);
  private readonly persistence = new IndexedDbPersistenceAdapter();
  private readonly configService = new BrowserConfigService();
  private toastCallback: (
    tone: "success" | "info" | "warning" | "error",
    title: string,
    detail?: string,
  ) => void = () => undefined;
  private notifier = new BrowserAlertNotifier(this.persistence, (tone, title, detail) =>
    this.toastCallback(tone, title, detail),
  );
  private storageBootStats = { recoveredFromCorruption: false, recoveredStaleJobs: 0 };

  setToastSink(
    fn: (
      tone: "success" | "info" | "warning" | "error",
      title: string,
      detail?: string,
    ) => void,
  ): void {
    this.toastCallback = fn;
  }

  getBackendMode(): RuntimeBackendMode {
    return this.mode;
  }

  getConfigService(): BrowserConfigService {
    return this.configService;
  }

  isLoopbackHost(): boolean {
    if (typeof window === "undefined") return false;
    const host = window.location.hostname;
    return host === "127.0.0.1" || host === "localhost" || host === "::1";
  }

  private async tryLoopbackHealth(): Promise<CloudHealthResponse | null> {
    const modeEnv = (import.meta as unknown as { env?: { MODE?: string } }).env?.MODE;
    const isTestOrLoopback = modeEnv === "test" || this.isLoopbackHost();
    if (!isTestOrLoopback) return null;

    try {
      const controller = new AbortController();
      const timer = modeEnv === "test" ? null : setTimeout(() => controller.abort(), 900);
      const health = await fetchHealth();
      if (timer) clearTimeout(timer);
      if (health && health.status === "OK" && health.mode === "OFFLINE" && !health.storage.sqlite_path.startsWith("IndexedDB")) {
        return health;
      }
      return null;
    } catch {
      return null;
    }
  }

  async bootstrap(): Promise<{
    backendMode: RuntimeBackendMode;
    health: CloudHealthResponse;
    requireAuth: boolean;
    operator: CloudOperatorSession | null;
    validToken: boolean;
  }> {
    const loopbackHealth = await this.tryLoopbackHealth();
    if (loopbackHealth) {
      this.mode = "loopback-server";
      const sess = await fetchAuthSession(null);
      return {
        backendMode: "loopback-server",
        health: loopbackHealth,
        requireAuth: sess.require_auth,
        operator: sess.operator,
        validToken: sess.authenticated,
      };
    }

    this.mode = "browser-native";
    const boot = await this.persistence.initialize();
    this.storageBootStats = {
      recoveredFromCorruption: boot.recoveredFromCorruption,
      recoveredStaleJobs: boot.recoveredStaleJobs,
    };
    const cfg = this.configService.getConfig();
    return {
      backendMode: "browser-native",
      health: this.configService.getHealthSnapshot(this.storageBootStats),
      requireAuth: Boolean(cfg.passkeyHash),
      operator: cfg.passkeyHash
        ? null
        : {
            operator_id: cfg.workspaceId,
            role: "ADMIN",
            auth_method: "browser_local_workspace",
            mode: "OFFLINE",
          },
      validToken: !cfg.passkeyHash,
    };
  }

  async switchBackendMode(target: RuntimeBackendMode): Promise<CloudHealthResponse> {
    if (target === "loopback-server") {
      const h = await fetchHealth();
      this.mode = "loopback-server";
      return h;
    }
    this.mode = "browser-native";
    const boot = await this.persistence.initialize();
    this.storageBootStats = {
      recoveredFromCorruption: boot.recoveredFromCorruption,
      recoveredStaleJobs: boot.recoveredStaleJobs,
    };
    return this.configService.getHealthSnapshot(this.storageBootStats);
  }

  async fetchDashboard(token: string | null): Promise<{
    mode: CloudOperatingMode;
    aws_connected: boolean;
    metrics: CloudDashboardMetrics;
    recent_jobs: CloudJobRecord[];
  }> {
    if (this.mode === "loopback-server") {
      return fetchDashboard(token);
    }
    const cfg = this.configService.getConfig();
    const res = await this.persistence.getDashboardMetrics(cfg.monthlyQuotaLimit);
    return {
      mode: "OFFLINE",
      aws_connected: false,
      metrics: res.metrics,
      recent_jobs: res.recentJobs,
    };
  }

  async fetchJobs(
    token: string | null,
    params: { limit?: number; state?: string; q?: string } = {},
  ): Promise<{ jobs: CloudJobRecord[] }> {
    if (this.mode === "loopback-server") {
      return fetchJobs(token, params);
    }
    const jobs = await this.persistence.listJobs(params);
    return { jobs };
  }

  async fetchAuditEvents(token: string | null, limit = 80): Promise<{ events: AuditEventRecord[] }> {
    if (this.mode === "loopback-server") {
      return fetchAuditEvents(token, limit);
    }
    const events = await this.persistence.listAuditEvents(limit);
    return { events };
  }

  async runPreflight(
    planText: string,
    token: string | null,
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<{ preflight: PreflightResult }> {
    if (this.mode === "loopback-server") {
      return runPreflight(planText, token);
    }
    const bytes = textEncoder.encode(planText);
    if (bytes.byteLength === 0 || bytes.byteLength > 5 * 1024 * 1024) {
      throw new CloudApiError(400, "SIZE_LIMIT_EXCEEDED", "Plan must be 1 byte..5 MiB.");
    }
    const preflight = await this.executor.preflight(bytes, onStage);
    return { preflight };
  }

  async submitAnalysisJob(
    params: { planText: string; filename: string; telemetryText?: string | null },
    token: string | null,
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<{
    status: string;
    upload_id: string;
    mode: CloudOperatingMode;
    report_prefix: string;
    job: CloudJobRecord;
    bundle: AnalysisBundle;
    duplicateReused?: boolean;
  }> {
    if (this.mode === "loopback-server") {
      return submitAnalysisJob(params, token);
    }

    const cfg = this.configService.getConfig();
    const rawBytes = textEncoder.encode(params.planText);
    if (rawBytes.byteLength === 0 || rawBytes.byteLength > 5 * 1024 * 1024) {
      throw new CloudApiError(400, "SIZE_LIMIT_EXCEEDED", "Plan must be 1 byte..5 MiB.");
    }
    const telemetryBytes = params.telemetryText?.trim()
      ? textEncoder.encode(params.telemetryText)
      : null;

    const inputSha = await sha256Hex(rawBytes);
    const quota = await this.persistence.consumeMonthlyQuota(currentMonthPk(), cfg.monthlyQuotaLimit);
    if (!quota.allowed) {
      throw new CloudApiError(
        429,
        "MONTHLY_QUOTA_EXCEEDED",
        `Local monthly analysis quota (${quota.used}/${cfg.monthlyQuotaLimit}) reached.`,
      );
    }

    const uploadId = makeUuid();
    const nowSec = Math.floor(Date.now() / 1000);
    const expiresAt = nowSec + cfg.retentionDays * 86400;

    let job: CloudJobRecord = {
      upload_id: uploadId,
      filename: params.filename,
      mode: "OFFLINE",
      operator_id: cfg.workspaceId,
      state: "PROCESSING",
      error_code: null,
      safe_reason: null,
      input_sha256: inputSha,
      report_sha256: null,
      report_prefix: `indexeddb://${cfg.workspaceId}/${uploadId}`,
      summary: null,
      stages: [],
      created_at: nowSec,
      updated_at: nowSec,
      last_event_time_ms: Date.now(),
      expires_at: expiresAt,
    };

    await this.persistence.saveJob(job);

    const stageList: JobStageEvent[] = [];
    const emit = (ev: JobStageEvent) => {
      const idx = stageList.findIndex((s) => s.stageId === ev.stageId);
      if (idx >= 0) stageList[idx] = ev;
      else stageList.push(ev);
      stageList.sort((a, b) => a.order - b.order);
      onStage?.(ev);
    };

    try {
      const result = await this.executor.analyze(
        { filename: params.filename, planBytes: rawBytes, telemetryBytes },
        emit,
      );

      const persistStartIso = new Date().toISOString();
      const tPersist = performance.now();
      await this.persistence.saveReportBundle(uploadId, result.bundle, params.planText);
      const persistDoneIso = new Date().toISOString();
      emit({
        stageId: "PERSISTENCE",
        order: 12,
        label: "Browser Persistence Commit",
        status: "COMPLETED",
        startedAtIso: persistStartIso,
        finishedAtIso: persistDoneIso,
        durationMs: Number((performance.now() - tPersist).toFixed(2)),
        summary: "Committed redacted bundle, manifest & raw plan bytes to IndexedDB.",
      });

      const exportIso = new Date().toISOString();
      emit({
        stageId: "REPORT_EXPORT",
        order: 13,
        label: "Report & Export Readiness",
        status: "COMPLETED",
        startedAtIso: exportIso,
        finishedAtIso: exportIso,
        durationMs: 0,
        summary: "Standalone HTML, Canonical JSON & Manifest ready for download.",
      });

      job = {
        ...job,
        state: "COMPLETED",
        report_sha256: result.bundle.manifest.report_sha256,
        summary: result.bundle.summary,
        stages: [...stageList],
        updated_at: Math.floor(Date.now() / 1000),
        last_event_time_ms: Date.now(),
      };
      await this.persistence.saveJob(job);
      await this.persistence.appendAuditEvent({
        operator_id: cfg.workspaceId,
        action: "BROWSER_ANALYSIS_COMPLETED",
        resource: `jobs/${uploadId}`,
        outcome: "COMPLETED",
        detail: `${params.filename} (${result.bundle.summary.total_findings} findings, SHA ${result.bundle.manifest.report_sha256.slice(0, 12)})`,
      });
      await this.notifier.notifyAnalysisAlerts(job, result.bundle);

      return {
        status: "COMPLETED",
        upload_id: uploadId,
        mode: "OFFLINE",
        report_prefix: job.report_prefix!,
        job,
        bundle: result.bundle,
      };
    } catch (err) {
      const code = (err as { code?: string })?.code ?? "ANALYSIS_FAILED";
      const message = err instanceof Error ? err.message : String(err);
      const isCancelled = code === "JOB_CANCELLED";
      job = {
        ...job,
        state: isCancelled ? "FAILED_TRANSIENT" : "REJECTED",
        error_code: code,
        safe_reason: message,
        stages: [...stageList],
        updated_at: Math.floor(Date.now() / 1000),
        last_event_time_ms: Date.now(),
      };
      await this.persistence.saveJob(job);
      await this.persistence.appendAuditEvent({
        operator_id: cfg.workspaceId,
        action: isCancelled ? "JOB_CANCELLED" : "ANALYSIS_REJECTED",
        resource: `jobs/${uploadId}`,
        outcome: job.state,
        detail: `${code}: ${message}`,
      });
      throw new CloudApiError(422, code, message);
    }
  }

  cancelActiveJob(): void {
    this.executor.cancelActiveJob();
  }

  async loadBundledSamplePlan(filename: string): Promise<{ filename: string; text: string }> {
    const base = resolveWebAssetBaseUrl();
    const resp = await fetch(`${base}scenarios/${encodeURIComponent(filename)}`);
    if (!resp.ok) {
      throw new Error(`Bundled sample scenario '${filename}' unavailable (${resp.status}).`);
    }
    return { filename, text: await resp.text() };
  }

  async fetchJobReport(uploadId: string, token: string | null): Promise<{ bundle: AnalysisBundle }> {
    if (this.mode === "loopback-server") {
      return fetchJobReport(uploadId, token);
    }
    const stored = await this.persistence.loadReportBundle(uploadId);
    if (!stored) {
      throw new CloudApiError(404, "REPORT_NOT_FOUND", "Stored report missing or corrupted in IndexedDB.");
    }
    return { bundle: stored.bundle };
  }

  async simulateJobControls(
    uploadId: string,
    selectedControlIds: string[],
    token: string | null,
  ): Promise<{ bundle: AnalysisBundle }> {
    if (this.mode === "loopback-server") {
      return simulateJobControls(uploadId, selectedControlIds, token);
    }
    const stored = await this.persistence.loadReportBundle(uploadId);
    if (!stored) {
      throw new CloudApiError(404, "REPORT_NOT_FOUND", "Stored job artifact not found.");
    }
    if (!stored.rawPlanText) {
      throw new CloudApiError(
        400,
        "RAW_PLAN_NOT_AVAILABLE",
        "Restored report without raw plan text cannot re-run live Pyodide control simulations.",
      );
    }
    const simBundle = await this.executor.simulate(
      textEncoder.encode(stored.rawPlanText),
      selectedControlIds,
    );
    return { bundle: simBundle };
  }

  async downloadJobArtifact(
    uploadId: string,
    format: "json" | "manifest" | "summary" | "html",
    token: string | null,
  ): Promise<{ filename: string; contentType: string; blob: Blob }> {
    if (this.mode === "loopback-server") {
      return downloadJobArtifact(uploadId, format, token);
    }
    const job = await this.persistence.getJob(uploadId);
    const stored = await this.persistence.loadReportBundle(uploadId);
    if (!stored) {
      throw new CloudApiError(404, "ARTIFACT_NOT_FOUND", "Report artifact unavailable in IndexedDB.");
    }
    return this.persistence.buildExportArtifact(
      uploadId,
      job?.filename ?? "plan.json",
      stored.bundle,
      format,
    );
  }

  async runRetentionCleanup(token: string | null): Promise<{
    purged_count: number;
    purged_upload_ids: string[];
  }> {
    if (this.mode === "loopback-server") {
      return runRetentionCleanup(token);
    }
    const res = await this.persistence.purgeExpiredJobs();
    return { purged_count: res.purgedCount, purged_upload_ids: res.purgedUploadIds };
  }

  async exportWorkspaceBackup(): Promise<PersistedBackupBundle> {
    return this.persistence.exportWorkspaceBackup(this.configService.getConfig().workspaceId);
  }

  async importWorkspaceBackup(backup: PersistedBackupBundle): Promise<{ importedJobs: number }> {
    return this.persistence.importWorkspaceBackup(backup);
  }

  async clearAllBrowserData(): Promise<void> {
    await this.persistence.clearAllData();
  }

  async login(
    operatorId: string,
    password: string,
  ): Promise<{ token: string; operator: CloudOperatorSession }> {
    if (this.mode === "loopback-server") {
      return loginOperator(operatorId, password);
    }
    const cfg = this.configService.getConfig();
    if (cfg.passkeyHash) {
      const digest = await sha256Hex(textEncoder.encode(password));
      if (digest !== cfg.passkeyHash) {
        throw new Error("Local workspace passkey did not match.");
      }
    }
    return {
      token: `local-session-${Date.now()}`,
      operator: {
        operator_id: operatorId || cfg.workspaceId,
        role: "ADMIN",
        auth_method: "browser_local_unlock",
        mode: "OFFLINE",
      },
    };
  }

  async logout(token: string | null): Promise<void> {
    if (this.mode === "loopback-server") {
      await logoutOperator(token);
    }
  }

  getPlanReader(): BrowserPlanReader {
    return this.planReader;
  }

  getPersistence(): IndexedDbPersistenceAdapter {
    return this.persistence;
  }
}

export const cloudRuntime = new CloudRuntimeCoordinator();
