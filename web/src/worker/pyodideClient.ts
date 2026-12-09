import type { AnalysisBundle, JobStageEvent, PreflightResult } from "../shared/types/cloudTypes";
import type { CloudWorkerRequest, CloudWorkerResponse } from "./pyodide.worker";

interface PendingRequest {
  resolve: (val: unknown) => void;
  reject: (err: Error & { code?: string }) => void;
  timeoutId: ReturnType<typeof setTimeout>;
  onStage?: (ev: JobStageEvent) => void;
}

const DEFAULT_TIMEOUT_MS = 45000;

export class CloudPyodideWorkerClient {
  private worker: Worker | null = null;
  private pending = new Map<string, PendingRequest>();
  private queue: Promise<void> = Promise.resolve();
  private counter = 0;
  private readyInfo: { coreVersion: string; pythonVersion: string } | null = null;

  private ensureWorker(): Worker {
    if (!this.worker) {
      this.worker = new Worker(new URL("./pyodide.worker.ts", import.meta.url), {
        type: "module",
      });
      this.worker.onmessage = (ev: MessageEvent<CloudWorkerResponse>) => {
        const msg = ev.data;
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        if (msg.type === "STAGE_EVENT") {
          entry.onStage?.(msg.event);
          return;
        }
        clearTimeout(entry.timeoutId);
        this.pending.delete(msg.id);
        if (msg.type === "ERROR") {
          const err = new Error(msg.message) as Error & { code?: string };
          err.code = msg.errorCode;
          entry.reject(err);
        } else {
          entry.resolve(msg);
        }
      };
      this.worker.onerror = (ev) => {
        this.rejectAllPending("WORKER_CRASHED", ev.message || "Pyodide Worker crashed unexpectedly.");
        this.restartWorker();
      };
    }
    return this.worker;
  }

  private rejectAllPending(code: string, message: string): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timeoutId);
      const err = new Error(message) as Error & { code?: string };
      err.code = code;
      entry.reject(err);
      this.pending.delete(id);
    }
  }

  private enqueue<T extends CloudWorkerResponse>(
    buildReq: (id: string) => CloudWorkerRequest,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<T> {
    const task = this.queue.then(
      () =>
        new Promise<T>((resolve, reject) => {
          const id = `cloud-req-${++this.counter}`;
          const worker = this.ensureWorker();
          const timeoutId = setTimeout(() => {
            this.pending.delete(id);
            this.restartWorker();
            const err = new Error(`Worker execution timed out after ${timeoutMs}ms.`) as Error & {
              code?: string;
            };
            err.code = "WORKER_TIMEOUT";
            reject(err);
          }, timeoutMs);
          this.pending.set(id, {
            resolve: (v) => resolve(v as T),
            reject,
            timeoutId,
            onStage,
          });
          worker.postMessage(buildReq(id));
        }),
    );
    this.queue = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  isReady(): boolean {
    return this.readyInfo !== null;
  }

  async initEngine(
    baseUrl: string,
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<{ coreVersion: string; pythonVersion: string }> {
    if (this.readyInfo) return this.readyInfo;
    const res = await this.enqueue<{
      id: string;
      type: "READY";
      coreVersion: string;
      pythonVersion: string;
    }>((id) => ({ id, type: "INIT_ENGINE", baseUrl }), 60000, onStage);
    this.readyInfo = { coreVersion: res.coreVersion, pythonVersion: res.pythonVersion };
    return this.readyInfo;
  }

  async preflightPlan(
    rawBytes: Uint8Array,
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<PreflightResult> {
    const res = await this.enqueue<{ id: string; type: "PREFLIGHT_RESULT"; payload: PreflightResult }>(
      (id) => ({ id, type: "PREFLIGHT_PLAN", rawBytes }),
      DEFAULT_TIMEOUT_MS,
      onStage,
    );
    return res.payload;
  }

  async analyzePlan(
    rawBytes: Uint8Array,
    telemetryBytes?: Uint8Array | null,
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<AnalysisBundle> {
    const res = await this.enqueue<{ id: string; type: "ANALYSIS_RESULT"; payload: AnalysisBundle }>(
      (id) => ({ id, type: "ANALYZE_PLAN", rawBytes, telemetryBytes }),
      DEFAULT_TIMEOUT_MS,
      onStage,
    );
    return res.payload;
  }

  async simulateRemediation(
    rawBytes: Uint8Array,
    selectedControlIds: string[],
    onStage?: (ev: JobStageEvent) => void,
  ): Promise<AnalysisBundle> {
    const res = await this.enqueue<{ id: string; type: "ANALYSIS_RESULT"; payload: AnalysisBundle }>(
      (id) => ({ id, type: "SIMULATE_REMEDIATION", rawBytes, selectedControlIds }),
      DEFAULT_TIMEOUT_MS,
      onStage,
    );
    return res.payload;
  }

  cancelActiveJob(): void {
    this.rejectAllPending("JOB_CANCELLED", "Analysis cancelled by user; worker reset cleanly.");
    this.restartWorker();
  }

  restartWorker(): void {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    this.readyInfo = null;
  }
}

export const cloudPyodideClient = new CloudPyodideWorkerClient();
