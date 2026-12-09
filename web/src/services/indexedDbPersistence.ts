import type {
  AnalysisBundle,
  AuditEventRecord,
  CloudDashboardMetrics,
  CloudJobRecord,
  Severity,
} from "../shared/types/cloudTypes";
import { buildBrowserCloudHtmlReport } from "./browserHtmlExporter";
import type { PersistedBackupBundle, ReportStore, StateRepository } from "./contracts";

const DB_NAME = "blastgraph_cloud_offline_v1";
const DB_VERSION = 1;
const STORE_JOBS = "jobs";
const STORE_REPORTS = "reports";
const STORE_AUDIT = "audit_log";
const STORE_QUOTA = "quota";

const SEVERITY_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

export function currentMonthPk(now = new Date()): string {
  const y = now.getUTCFullYear();
  const m = String(now.getUTCMonth() + 1).padStart(2, "0");
  return `${y}-${m}`;
}

interface ReportRecord {
  upload_id: string;
  bundle: AnalysisBundle;
  rawPlanText?: string;
}

interface QuotaRecord {
  month_pk: string;
  used: number;
}

function wrapStorageError(err: unknown, context: string): Error {
  const name = err instanceof DOMException ? err.name : "";
  if (name === "QuotaExceededError") {
    const out = new Error(
      `Browser storage quota exceeded during ${context}. Export and purge older jobs in Job History.`,
    ) as Error & { code?: string };
    out.code = "STORAGE_QUOTA_EXCEEDED";
    return out;
  }
  return err instanceof Error ? err : new Error(String(err));
}

function isValidJobRecord(val: unknown): val is CloudJobRecord {
  if (!val || typeof val !== "object") return false;
  const o = val as Record<string, unknown>;
  return (
    typeof o.upload_id === "string" &&
    o.upload_id.length > 0 &&
    typeof o.filename === "string" &&
    typeof o.state === "string" &&
    typeof o.created_at === "number"
  );
}

export class IndexedDbPersistenceAdapter implements StateRepository, ReportStore {
  private dbPromise: Promise<IDBDatabase> | null = null;
  // In-memory fallback map ONLY when browser restricts indexedDB (e.g. strict jsdom / private sandbox)
  private memFallback = false;
  private memJobs = new Map<string, CloudJobRecord>();
  private memReports = new Map<string, ReportRecord>();
  private memAudit: AuditEventRecord[] = [];
  private memQuota = new Map<string, number>();
  private nextAuditId = 1;

  private recoveredFromCorruption = false;
  private recoveredStaleJobs = 0;

  private openDb(): Promise<IDBDatabase> {
    if (typeof indexedDB === "undefined") {
      this.memFallback = true;
      return Promise.reject(new Error("INDEXEDDB_UNAVAILABLE"));
    }
    if (this.dbPromise) return this.dbPromise;
    this.dbPromise = new Promise((resolve, reject) => {
      try {
        const req = indexedDB.open(DB_NAME, DB_VERSION);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(STORE_JOBS)) {
            const jobStore = db.createObjectStore(STORE_JOBS, { keyPath: "upload_id" });
            jobStore.createIndex("by_input_sha256", "input_sha256", { unique: false });
            jobStore.createIndex("by_created_at", "created_at", { unique: false });
          }
          if (!db.objectStoreNames.contains(STORE_REPORTS)) {
            db.createObjectStore(STORE_REPORTS, { keyPath: "upload_id" });
          }
          if (!db.objectStoreNames.contains(STORE_AUDIT)) {
            db.createObjectStore(STORE_AUDIT, { keyPath: "id", autoIncrement: true });
          }
          if (!db.objectStoreNames.contains(STORE_QUOTA)) {
            db.createObjectStore(STORE_QUOTA, { keyPath: "month_pk" });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => {
          this.memFallback = true;
          reject(req.error ?? new Error("IndexedDB open error"));
        };
      } catch (err) {
        this.memFallback = true;
        reject(err);
      }
    });
    return this.dbPromise;
  }

  private async withStore<T>(
    storeName: string,
    mode: IDBTransactionMode,
    op: (store: IDBObjectStore) => Promise<T> | IDBRequest<T>,
  ): Promise<T> {
    const db = await this.openDb();
    return new Promise<T>((resolve, reject) => {
      const tx = db.transaction(storeName, mode);
      const store = tx.objectStore(storeName);
      let reqResult: unknown;
      Promise.resolve(op(store))
        .then((res) => {
          if (res && typeof res === "object" && "onsuccess" in (res as object)) {
            const idbReq = res as IDBRequest<T>;
            idbReq.onsuccess = () => {
              reqResult = idbReq.result;
            };
            idbReq.onerror = () => reject(wrapStorageError(idbReq.error, storeName));
          } else {
            reqResult = res;
          }
        })
        .catch((err) => reject(wrapStorageError(err, storeName)));
      tx.oncomplete = () => resolve(reqResult as T);
      tx.onerror = () => reject(wrapStorageError(tx.error, storeName));
      tx.onabort = () => reject(wrapStorageError(tx.error, storeName));
    });
  }

  private async getAllRaw<T>(storeName: string): Promise<T[]> {
    if (this.memFallback) {
      if (storeName === STORE_JOBS) return Array.from(this.memJobs.values()) as unknown as T[];
      if (storeName === STORE_REPORTS) return Array.from(this.memReports.values()) as unknown as T[];
      if (storeName === STORE_AUDIT) return [...this.memAudit] as unknown as T[];
      return [];
    }
    try {
      const db = await this.openDb();
      return await new Promise<T[]>((resolve, reject) => {
        const tx = db.transaction(storeName, "readonly");
        const store = tx.objectStore(storeName);
        const req = store.getAll();
        req.onsuccess = () => resolve((req.result as T[]) ?? []);
        req.onerror = () => reject(wrapStorageError(req.error, storeName));
      });
    } catch {
      return [];
    }
  }

  private async getAllEntries(storeName: string): Promise<{ key: IDBValidKey; value: unknown }[]> {
    if (this.memFallback) {
      if (storeName === STORE_JOBS) {
        return Array.from(this.memJobs.entries()).map(([k, v]) => ({ key: k, value: v }));
      }
      return [];
    }
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, "readonly");
      const store = tx.objectStore(storeName);
      const out: { key: IDBValidKey; value: unknown }[] = [];
      const curReq = store.openCursor();
      curReq.onsuccess = () => {
        const cur = curReq.result;
        if (cur) {
          out.push({ key: cur.key, value: cur.value });
          cur.continue();
        } else {
          resolve(out);
        }
      };
      curReq.onerror = () => reject(curReq.error);
    });
  }

  async initialize(): Promise<{
    recoveredFromCorruption: boolean;
    recoveredStaleJobs: number;
    schemaVersion: number;
  }> {
    this.recoveredFromCorruption = false;
    this.recoveredStaleJobs = 0;

    try {
      await this.openDb();
    } catch {
      return { recoveredFromCorruption: false, recoveredStaleJobs: 0, schemaVersion: DB_VERSION };
    }

    const entries = await this.getAllEntries(STORE_JOBS);
    const now = Math.floor(Date.now() / 1000);

    for (const item of entries) {
      if (!isValidJobRecord(item.value)) {
        this.recoveredFromCorruption = true;
        if (!this.memFallback) {
          await this.withStore(STORE_JOBS, "readwrite", (s) => s.delete(item.key)).catch(() => undefined);
        }
        await this.appendAuditEvent({
          operator_id: "browser-storage-guard",
          action: "CORRUPT_RECORD_QUARANTINED",
          resource: `jobs/${String(item.key)}`,
          outcome: "RECOVERED",
          detail: "Removed malformed job record from IndexedDB without impacting workspace integrity.",
        });
        continue;
      }
      if (item.value.state === "PROCESSING" || item.value.state === "PENDING") {
        this.recoveredStaleJobs += 1;
        const recovered: CloudJobRecord = {
          ...item.value,
          state: "FAILED_TRANSIENT",
          error_code: "INTERRUPTED_BROWSER_SESSION",
          safe_reason: "Previous browser session closed before worker execution completed.",
          updated_at: now,
          last_event_time_ms: Date.now(),
        };
        await this.saveJob(recovered);
        await this.appendAuditEvent({
          operator_id: recovered.operator_id ?? "local-browser-workspace",
          action: "CRASH_RECOVERY",
          resource: `jobs/${recovered.upload_id}`,
          outcome: "RECOVERED",
          detail: "Marked incomplete job from prior browser session as FAILED_TRANSIENT.",
        });
      }
    }

    return {
      recoveredFromCorruption: this.recoveredFromCorruption,
      recoveredStaleJobs: this.recoveredStaleJobs,
      schemaVersion: DB_VERSION,
    };
  }

  async listJobs(filter?: { state?: string; q?: string; limit?: number }): Promise<CloudJobRecord[]> {
    const raw = await this.getAllRaw<unknown>(STORE_JOBS);
    const valid = raw.filter(isValidJobRecord).sort((a, b) => b.created_at - a.created_at);
    const st = filter?.state;
    const q = (filter?.q ?? "").trim().toLowerCase();
    const limit = filter?.limit ?? 100;

    return valid
      .filter((job) => {
        if (st && st !== "ALL" && job.state !== st) return false;
        if (!q) return true;
        return (
          job.filename.toLowerCase().includes(q) ||
          job.upload_id.toLowerCase().includes(q) ||
          (job.input_sha256 ?? "").toLowerCase().includes(q)
        );
      })
      .slice(0, limit);
  }

  async getJob(uploadId: string): Promise<CloudJobRecord | null> {
    if (this.memFallback) {
      return this.memJobs.get(uploadId) ?? null;
    }
    const raw = await this.withStore<unknown>(STORE_JOBS, "readonly", (s) => s.get(uploadId));
    if (raw === undefined || raw === null) return null;
    if (!isValidJobRecord(raw)) {
      this.recoveredFromCorruption = true;
      return null;
    }
    return raw;
  }

  async findByInputSha256(inputSha256: string): Promise<CloudJobRecord | null> {
    const all = await this.listJobs({ state: "COMPLETED", limit: 250 });
    return all.find((j) => j.input_sha256 === inputSha256) ?? null;
  }

  async saveJob(job: CloudJobRecord): Promise<void> {
    if (this.memFallback) {
      this.memJobs.set(job.upload_id, job);
      return;
    }
    await this.withStore(STORE_JOBS, "readwrite", (s) => s.put(job));
  }

  async deleteJob(uploadId: string): Promise<void> {
    if (this.memFallback) {
      this.memJobs.delete(uploadId);
      this.memReports.delete(uploadId);
      return;
    }
    await this.withStore(STORE_JOBS, "readwrite", (s) => s.delete(uploadId));
    await this.deleteReportBundle(uploadId);
  }

  async saveReportBundle(
    uploadId: string,
    bundle: AnalysisBundle,
    rawPlanText?: string,
  ): Promise<void> {
    const record: ReportRecord = { upload_id: uploadId, bundle, rawPlanText };
    if (this.memFallback) {
      this.memReports.set(uploadId, record);
      return;
    }
    await this.withStore(STORE_REPORTS, "readwrite", (s) => s.put(record));
  }

  async loadReportBundle(
    uploadId: string,
  ): Promise<{ bundle: AnalysisBundle; rawPlanText?: string } | null> {
    let raw: unknown;
    if (this.memFallback) {
      raw = this.memReports.get(uploadId) ?? null;
    } else {
      raw = await this.withStore<unknown>(STORE_REPORTS, "readonly", (s) => s.get(uploadId));
    }
    if (!raw || typeof raw !== "object") return null;
    const rec = raw as Partial<ReportRecord>;
    if (!rec.bundle || typeof rec.bundle !== "object" || !rec.bundle.report || !rec.bundle.manifest) {
      this.recoveredFromCorruption = true;
      await this.appendAuditEvent({
        operator_id: "browser-storage-guard",
        action: "CORRUPT_REPORT_DETECTED",
        resource: `reports/${uploadId}`,
        outcome: "QUARANTINED",
        detail: "Stored report payload failed integrity structure check.",
      });
      return null;
    }
    return { bundle: rec.bundle, rawPlanText: rec.rawPlanText };
  }

  async deleteReportBundle(uploadId: string): Promise<void> {
    if (this.memFallback) {
      this.memReports.delete(uploadId);
      return;
    }
    await this.withStore(STORE_REPORTS, "readwrite", (s) => s.delete(uploadId));
  }

  buildExportArtifact(
    uploadId: string,
    filename: string,
    bundle: AnalysisBundle,
    format: "json" | "manifest" | "summary" | "html",
  ): { filename: string; contentType: string; blob: Blob } {
    if (format === "html") {
      const htmlText = buildBrowserCloudHtmlReport(bundle, {
        uploadId,
        filename,
        mode: bundle.report.metadata.mode,
        runtimeLabel: "GitHub Pages / Browser-Native Pyodide + IndexedDB",
      });
      return {
        filename: `${uploadId}-report.html`,
        contentType: "text/html; charset=utf-8",
        blob: new Blob([htmlText], { type: "text/html; charset=utf-8" }),
      };
    }
    const payload =
      format === "manifest"
        ? bundle.manifest
        : format === "summary"
          ? bundle.summary
          : bundle.report;
    const suffix =
      format === "manifest" ? "manifest.json" : format === "summary" ? "report-summary.json" : "report.json";
    return {
      filename: `${uploadId}-${suffix}`,
      contentType: "application/json; charset=utf-8",
      blob: new Blob([JSON.stringify(payload, null, 2)], { type: "application/json; charset=utf-8" }),
    };
  }

  async appendAuditEvent(
    entry: Omit<AuditEventRecord, "id" | "timestamp_utc">,
  ): Promise<void> {
    const rec: Omit<AuditEventRecord, "id"> & { id?: number } = {
      timestamp_utc: new Date().toISOString(),
      ...entry,
    };
    if (this.memFallback) {
      this.memAudit.push({ id: this.nextAuditId++, ...rec });
      return;
    }
    await this.withStore(STORE_AUDIT, "readwrite", (s) => s.add(rec));
  }

  async listAuditEvents(limit = 80): Promise<AuditEventRecord[]> {
    const raw = await this.getAllRaw<AuditEventRecord>(STORE_AUDIT);
    return raw.sort((a, b) => (b.id ?? 0) - (a.id ?? 0)).slice(0, limit);
  }

  async consumeMonthlyQuota(
    monthPk: string,
    limit: number,
  ): Promise<{ allowed: boolean; used: number }> {
    if (this.memFallback) {
      const cur = this.memQuota.get(monthPk) ?? 0;
      if (cur >= limit) return { allowed: false, used: cur };
      const next = cur + 1;
      this.memQuota.set(monthPk, next);
      return { allowed: true, used: next };
    }
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_QUOTA, "readwrite");
      const store = tx.objectStore(STORE_QUOTA);
      const getReq = store.get(monthPk);
      let out = { allowed: true, used: 1 };
      getReq.onsuccess = () => {
        const curRec = getReq.result as QuotaRecord | undefined;
        const cur = curRec?.used ?? 0;
        if (cur >= limit) {
          out = { allowed: false, used: cur };
          return;
        }
        const next = cur + 1;
        out = { allowed: true, used: next };
        store.put({ month_pk: monthPk, used: next } satisfies QuotaRecord);
      };
      getReq.onerror = () => reject(wrapStorageError(getReq.error, STORE_QUOTA));
      tx.oncomplete = () => resolve(out);
      tx.onerror = () => reject(wrapStorageError(tx.error, STORE_QUOTA));
    });
  }

  async getDashboardMetrics(monthlyLimit: number): Promise<{
    metrics: CloudDashboardMetrics;
    recentJobs: CloudJobRecord[];
  }> {
    const jobs = await this.listJobs({ limit: 500 });
    const monthPk = currentMonthPk();
    let used = 0;
    if (this.memFallback) {
      used = this.memQuota.get(monthPk) ?? 0;
    } else {
      const qRec = await this.withStore<QuotaRecord | undefined>(STORE_QUOTA, "readonly", (s) =>
        s.get(monthPk),
      ).catch(() => undefined);
      used = qRec?.used ?? jobs.length;
    }

    const sevTotals: Record<Severity, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
    };
    let completed = 0;
    let active = 0;
    let failed = 0;
    let totalFindings = 0;
    let confirmed = 0;
    let potential = 0;
    let indeterminate = 0;

    for (const j of jobs) {
      if (j.state === "COMPLETED") completed += 1;
      else if (j.state === "PENDING" || j.state === "PROCESSING") active += 1;
      else failed += 1;

      if (j.summary) {
        totalFindings += j.summary.total_findings ?? 0;
        confirmed += j.summary.confirmed_path_count ?? j.summary.confirmed_attack_path_count ?? 0;
        potential += j.summary.potential_path_count ?? 0;
        indeterminate += j.summary.indeterminate_path_count ?? 0;
        for (const sev of SEVERITY_ORDER) {
          sevTotals[sev] += j.summary.severity_counts?.[sev] ?? 0;
        }
      }
    }

    return {
      metrics: {
        total_jobs: jobs.length,
        completed_jobs: completed,
        active_jobs: active,
        failed_or_rejected_jobs: failed,
        total_findings: totalFindings,
        severity_totals: sevTotals,
        confirmed_attack_paths: confirmed,
        potential_attack_paths: potential,
        indeterminate_attack_paths: indeterminate,
        quota: {
          month_pk: monthPk,
          used,
          limit: monthlyLimit,
          remaining: Math.max(0, monthlyLimit - used),
        },
        recovered_from_corruption: this.recoveredFromCorruption,
      },
      recentJobs: jobs.slice(0, 10),
    };
  }

  async purgeExpiredJobs(
    nowSec = Math.floor(Date.now() / 1000),
  ): Promise<{ purgedCount: number; purgedUploadIds: string[] }> {
    const all = await this.listJobs({ limit: 1000 });
    const expired = all.filter((j) => j.expires_at > 0 && j.expires_at <= nowSec);
    const ids: string[] = [];
    for (const j of expired) {
      await this.deleteJob(j.upload_id);
      ids.push(j.upload_id);
    }
    if (ids.length > 0) {
      await this.appendAuditEvent({
        operator_id: "local-browser-workspace",
        action: "RETENTION_CLEANUP",
        resource: "jobs/expired",
        outcome: "PURGED",
        detail: `Purged ${ids.length} expired local job(s) from IndexedDB.`,
      });
    }
    return { purgedCount: ids.length, purgedUploadIds: ids };
  }

  async exportWorkspaceBackup(workspaceId: string): Promise<PersistedBackupBundle> {
    const [jobs, reportsList, auditLog] = await Promise.all([
      this.listJobs({ limit: 1000 }),
      this.getAllRaw<ReportRecord>(STORE_REPORTS),
      this.listAuditEvents(500),
    ]);
    const reports: Record<string, { bundle: AnalysisBundle; rawPlanText?: string }> = {};
    for (const r of reportsList) {
      if (r && typeof r.upload_id === "string" && r.bundle) {
        reports[r.upload_id] = { bundle: r.bundle, rawPlanText: r.rawPlanText };
      }
    }
    const quotaRows = await this.getAllRaw<QuotaRecord>(STORE_QUOTA);
    const quota: Record<string, number> = {};
    for (const q of quotaRows) {
      quota[q.month_pk] = q.used;
    }
    return {
      schema_version: "1.0.0",
      exported_at_utc: new Date().toISOString(),
      workspace_id: workspaceId,
      jobs,
      reports,
      audit_log: auditLog,
      quota,
    };
  }

  async importWorkspaceBackup(
    backup: PersistedBackupBundle,
  ): Promise<{ importedJobs: number }> {
    if (!backup || typeof backup !== "object" || !Array.isArray(backup.jobs)) {
      throw new Error("Invalid workspace backup format: missing jobs array.");
    }
    let imported = 0;
    for (const job of backup.jobs) {
      if (!isValidJobRecord(job)) continue;
      await this.saveJob(job);
      const rep = backup.reports?.[job.upload_id];
      if (rep && rep.bundle) {
        await this.saveReportBundle(job.upload_id, rep.bundle, rep.rawPlanText);
      }
      imported += 1;
    }
    await this.appendAuditEvent({
      operator_id: "local-browser-workspace",
      action: "WORKSPACE_BACKUP_RESTORED",
      resource: `workspace/${backup.workspace_id || "default"}`,
      outcome: "COMPLETED",
      detail: `Restored ${imported} job record(s) from exported backup JSON.`,
    });
    return { importedJobs: imported };
  }

  async clearAllData(): Promise<void> {
    if (this.memFallback) {
      this.memJobs.clear();
      this.memReports.clear();
      this.memAudit = [];
      this.memQuota.clear();
      return;
    }
    await Promise.all([
      this.withStore(STORE_JOBS, "readwrite", (s) => s.clear()),
      this.withStore(STORE_REPORTS, "readwrite", (s) => s.clear()),
      this.withStore(STORE_AUDIT, "readwrite", (s) => s.clear()),
      this.withStore(STORE_QUOTA, "readwrite", (s) => s.clear()),
    ]);
  }
}
