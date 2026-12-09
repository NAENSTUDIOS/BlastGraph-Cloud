import type {
  AnalysisBundle,
  AuditEventRecord,
  CloudDashboardMetrics,
  CloudHealthResponse,
  CloudJobRecord,
  JobStageEvent,
  PreflightResult,
} from "../shared/types/cloudTypes";

export interface PlanInputPayload {
  filename: string;
  planBytes: Uint8Array;
  telemetryBytes?: Uint8Array | null;
}

export interface PlanReader {
  readAndValidateSyntax(file: File): Promise<{ filename: string; rawBytes: Uint8Array }>;
  preflight(rawBytes: Uint8Array): Promise<PreflightResult>;
}

export interface PersistedBackupBundle {
  schema_version: string;
  exported_at_utc: string;
  workspace_id: string;
  jobs: CloudJobRecord[];
  reports: Record<string, { bundle: AnalysisBundle; rawPlanText?: string }>;
  audit_log: AuditEventRecord[];
  quota: Record<string, number>;
}

export interface StateRepository {
  initialize(): Promise<{
    recoveredFromCorruption: boolean;
    recoveredStaleJobs: number;
    schemaVersion: number;
  }>;
  listJobs(filter?: { state?: string; q?: string; limit?: number }): Promise<CloudJobRecord[]>;
  getJob(uploadId: string): Promise<CloudJobRecord | null>;
  findByInputSha256(inputSha256: string): Promise<CloudJobRecord | null>;
  saveJob(job: CloudJobRecord): Promise<void>;
  deleteJob(uploadId: string): Promise<void>;
  getDashboardMetrics(monthlyLimit: number): Promise<{
    metrics: CloudDashboardMetrics;
    recentJobs: CloudJobRecord[];
  }>;
  appendAuditEvent(entry: Omit<AuditEventRecord, "id" | "timestamp_utc">): Promise<void>;
  listAuditEvents(limit?: number): Promise<AuditEventRecord[]>;
  consumeMonthlyQuota(monthPk: string, limit: number): Promise<{ allowed: boolean; used: number }>;
  purgeExpiredJobs(nowSec?: number): Promise<{ purgedCount: number; purgedUploadIds: string[] }>;
  exportWorkspaceBackup(workspaceId: string): Promise<PersistedBackupBundle>;
  importWorkspaceBackup(backup: PersistedBackupBundle): Promise<{ importedJobs: number }>;
  clearAllData(): Promise<void>;
}

export interface ReportStore {
  saveReportBundle(
    uploadId: string,
    bundle: AnalysisBundle,
    rawPlanText?: string,
  ): Promise<void>;
  loadReportBundle(uploadId: string): Promise<{ bundle: AnalysisBundle; rawPlanText?: string } | null>;
  deleteReportBundle(uploadId: string): Promise<void>;
  buildExportArtifact(
    uploadId: string,
    filename: string,
    bundle: AnalysisBundle,
    format: "json" | "manifest" | "summary" | "html",
  ): { filename: string; contentType: string; blob: Blob };
}

export interface AlertNotifier {
  notifyAnalysisAlerts(job: CloudJobRecord, bundle: AnalysisBundle): Promise<void>;
  notifyNotice(
    tone: "success" | "info" | "warning" | "error",
    title: string,
    detail?: string,
  ): void;
}

export interface LocalWorkspaceConfig {
  workspaceId: string;
  workspaceLabel: string;
  monthlyQuotaLimit: number;
  retentionDays: number;
  passkeyHash: string | null;
}

export interface LocalConfiguration {
  getConfig(): LocalWorkspaceConfig;
  updateConfig(partial: Partial<LocalWorkspaceConfig>): LocalWorkspaceConfig;
  getHealthSnapshot(storageStats: {
    recoveredFromCorruption: boolean;
    recoveredStaleJobs: number;
  }): CloudHealthResponse;
}

export interface JobExecutor {
  isReady(): boolean;
  boot(onStage?: (ev: JobStageEvent) => void): Promise<{ coreVersion: string; pythonVersion: string }>;
  preflight(rawBytes: Uint8Array, onStage?: (ev: JobStageEvent) => void): Promise<PreflightResult>;
  analyze(
    input: PlanInputPayload,
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<{ bundle: AnalysisBundle; stages: JobStageEvent[] }>;
  simulate(
    rawPlanBytes: Uint8Array,
    selectedControlIds: string[],
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<AnalysisBundle>;
  cancelActiveJob(): void;
  restartWorker(): void;
}
