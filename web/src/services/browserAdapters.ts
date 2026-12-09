import {
  PINNED_CORE_VERSION,
  PINNED_CORE_WHEEL_SHA256,
} from "../shared/constants/corePinned";
import type {
  AnalysisBundle,
  CloudHealthResponse,
  CloudJobRecord,
  JobStageEvent,
  PreflightResult,
} from "../shared/types/cloudTypes";
import { cloudPyodideClient } from "../worker/pyodideClient";
import { inspectUploadedPdf, MAX_PDF_INPUT_BYTES } from "../shared/utils/pdfPlanExtractor";
import type {
  AlertNotifier,
  JobExecutor,
  LocalConfiguration,
  LocalWorkspaceConfig,
  PlanInputPayload,
  PlanReader,
  StateRepository,
} from "./contracts";

export function resolveWebAssetBaseUrl(): string {
  if (typeof window === "undefined") return "./";
  const loc = window.location;
  return loc.pathname.endsWith("/") || /\.html?$/i.test(loc.pathname)
    ? new URL("./", loc.href).href
    : `${loc.origin}${loc.pathname}/`;
}

export class BrowserPlanReader implements PlanReader {
  constructor(private readonly executor: JobExecutor) {}

  async readAndValidateSyntax(file: File): Promise<{ filename: string; rawBytes: Uint8Array }> {
    const lower = file.name.toLowerCase();
    const isPdf = lower.endsWith(".pdf") || file.type === "application/pdf";
    const isJson = lower.endsWith(".json") || (file.type && file.type.includes("json"));
    if (!isPdf && !isJson) {
      throw new Error(`Unsupported file '${file.name}'. Expected a Terraform plan (.json) or PDF (.pdf).`);
    }
    const maxCap = isPdf ? MAX_PDF_INPUT_BYTES : 5 * 1024 * 1024;
    if (file.size <= 0 || file.size > maxCap) {
      throw new Error(`Plan file size (${file.size} bytes) outside allowed 1B..${isPdf ? "10MiB" : "5MiB"} bounds.`);
    }
    const rawBytes = new Uint8Array(await file.arrayBuffer());
    if (isPdf) {
      const pdfRes = await inspectUploadedPdf(file.name, rawBytes);
      if (pdfRes.kind !== "terraform_plan_json" || !pdfRes.jsonBytes) {
        throw new Error(
          `PDF '${file.name}' does not contain an embedded terraform show -json payload.`,
        );
      }
      return { filename: file.name, rawBytes: pdfRes.jsonBytes };
    }
    return { filename: file.name, rawBytes };
  }

  async preflight(rawBytes: Uint8Array): Promise<PreflightResult> {
    if (!this.executor.isReady()) {
      await this.executor.boot();
    }
    return this.executor.preflight(rawBytes);
  }
}

export class PyodideJobExecutor implements JobExecutor {
  isReady(): boolean {
    return cloudPyodideClient.isReady();
  }

  async boot(onStage?: (ev: JobStageEvent) => void): Promise<{ coreVersion: string; pythonVersion: string }> {
    return cloudPyodideClient.initEngine(resolveWebAssetBaseUrl(), onStage);
  }

  async preflight(rawBytes: Uint8Array, onStage?: (ev: JobStageEvent) => void): Promise<PreflightResult> {
    if (!cloudPyodideClient.isReady()) {
      await this.boot(onStage);
    }
    return cloudPyodideClient.preflightPlan(rawBytes, onStage);
  }

  async analyze(
    input: PlanInputPayload,
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<{ bundle: AnalysisBundle; stages: JobStageEvent[] }> {
    const stageMap = new Map<string, JobStageEvent>();
    const collect = (ev: JobStageEvent) => {
      stageMap.set(ev.stageId, ev);
      onStage?.(ev);
    };
    if (!cloudPyodideClient.isReady()) {
      await this.boot(collect);
    }
    const bundle = await cloudPyodideClient.analyzePlan(input.planBytes, input.telemetryBytes, collect);
    const ordered = Array.from(stageMap.values()).sort((a, b) => a.order - b.order);
    return { bundle, stages: ordered };
  }

  async simulate(
    rawPlanBytes: Uint8Array,
    selectedControlIds: string[],
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<AnalysisBundle> {
    if (!cloudPyodideClient.isReady()) {
      await this.boot(onStage);
    }
    return cloudPyodideClient.simulateRemediation(rawPlanBytes, selectedControlIds, onStage);
  }

  cancelActiveJob(): void {
    cloudPyodideClient.cancelActiveJob();
  }

  restartWorker(): void {
    cloudPyodideClient.restartWorker();
  }
}

export class BrowserAlertNotifier implements AlertNotifier {
  constructor(
    private readonly repo: StateRepository,
    private readonly pushToastFn: (
      tone: "success" | "info" | "warning" | "error",
      title: string,
      detail?: string,
    ) => void,
  ) {}

  async notifyAnalysisAlerts(job: CloudJobRecord, bundle: AnalysisBundle): Promise<void> {
    const hc = bundle.summary.confirmed_high_critical_count ?? 0;
    if (hc > 0) {
      await this.repo.appendAuditEvent({
        operator_id: job.operator_id ?? "browser-local-workspace",
        action: "LOCAL_HIGH_CRITICAL_ALERT",
        resource: `jobs/${job.upload_id}`,
        outcome: "RECORDED",
        detail: `${hc} confirmed HIGH/CRITICAL finding(s) recorded locally (static browser mode — no SNS email sent).`,
      });
    }
  }

  notifyNotice(tone: "success" | "info" | "warning" | "error", title: string, detail?: string): void {
    this.pushToastFn(tone, title, detail);
  }
}

const CONFIG_STORAGE_KEY = "blastgraph_cloud_browser_config_v1";

const DEFAULT_CONFIG: LocalWorkspaceConfig = {
  workspaceId: "default-local",
  workspaceLabel: "Local Browser Workspace",
  monthlyQuotaLimit: 100,
  retentionDays: 30,
  passkeyHash: null,
};

export class BrowserConfigService implements LocalConfiguration {
  getConfig(): LocalWorkspaceConfig {
    try {
      const raw = typeof window !== "undefined" ? window.localStorage.getItem(CONFIG_STORAGE_KEY) : null;
      if (!raw) return { ...DEFAULT_CONFIG };
      const parsed = JSON.parse(raw) as Partial<LocalWorkspaceConfig>;
      return {
        workspaceId: typeof parsed.workspaceId === "string" && parsed.workspaceId ? parsed.workspaceId : DEFAULT_CONFIG.workspaceId,
        workspaceLabel: typeof parsed.workspaceLabel === "string" && parsed.workspaceLabel ? parsed.workspaceLabel : DEFAULT_CONFIG.workspaceLabel,
        monthlyQuotaLimit: typeof parsed.monthlyQuotaLimit === "number" && parsed.monthlyQuotaLimit >= 1 ? parsed.monthlyQuotaLimit : DEFAULT_CONFIG.monthlyQuotaLimit,
        retentionDays: typeof parsed.retentionDays === "number" && parsed.retentionDays >= 1 ? parsed.retentionDays : DEFAULT_CONFIG.retentionDays,
        passkeyHash: typeof parsed.passkeyHash === "string" ? parsed.passkeyHash : null,
      };
    } catch {
      return { ...DEFAULT_CONFIG };
    }
  }

  updateConfig(partial: Partial<LocalWorkspaceConfig>): LocalWorkspaceConfig {
    const next = { ...this.getConfig(), ...partial };
    try {
      if (typeof window !== "undefined") {
        window.localStorage.setItem(CONFIG_STORAGE_KEY, JSON.stringify(next));
      }
    } catch {
      // Ignore storage failures cleanly
    }
    return next;
  }

  getHealthSnapshot(storageStats: {
    recoveredFromCorruption: boolean;
    recoveredStaleJobs: number;
  }): CloudHealthResponse {
    return {
      status: "OK",
      mode: "OFFLINE",
      aws_connected: false,
      core_version: PINNED_CORE_VERSION,
      core_wheel_sha256: PINNED_CORE_WHEEL_SHA256,
      auth_mode: "LOCAL_OPTIONAL",
      storage: {
        sqlite_path: "IndexedDB (blastgraph_cloud_offline_v1)",
        recovered_from_corruption: storageStats.recoveredFromCorruption,
        recovered_stale_jobs: storageStats.recoveredStaleJobs,
      },
    };
  }
}
