import { useRef, useState } from "react";
import { Download, Eye, Filter, RefreshCw, Search, Trash2, Upload } from "lucide-react";
import { cloudRuntime } from "../../services/runtimeBackend";
import { triggerBlobDownload, useCloudStore } from "../../app/store";
import type { CloudJobRecord } from "../../shared/types/cloudTypes";

const STATE_OPTIONS = ["ALL", "COMPLETED", "PROCESSING", "REJECTED", "FAILED_TRANSIENT"] as const;

export function JobsHistoryView() {
  const jobs = useCloudStore((s) => s.jobs);
  const activeJob = useCloudStore((s) => s.activeJob);
  const jobStateFilter = useCloudStore((s) => s.jobStateFilter);
  const jobSearchQuery = useCloudStore((s) => s.jobSearchQuery);
  const authToken = useCloudStore((s) => s.authToken);
  const requireAuth = useCloudStore((s) => s.requireAuth);
  const operator = useCloudStore((s) => s.operator);

  const setJobFilters = useCloudStore((s) => s.setJobFilters);
  const refreshWorkspaceData = useCloudStore((s) => s.refreshWorkspaceData);
  const openJob = useCloudStore((s) => s.openJob);
  const backendMode = useCloudStore((s) => s.backendMode);
  const triggerCleanup = useCloudStore((s) => s.triggerCleanup);
  const exportBackupBundle = useCloudStore((s) => s.exportBackupBundle);
  const importBackupBundle = useCloudStore((s) => s.importBackupBundle);
  const clearLocalWorkspace = useCloudStore((s) => s.clearLocalWorkspace);
  const pushToast = useCloudStore((s) => s.pushToast);

  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [jobSortBy, setJobSortBy] = useState<"newest" | "confirmed" | "findings" | "filename">("newest");
  const restoreInputRef = useRef<HTMLInputElement | null>(null);
  const canCleanup = !requireAuth || operator?.role === "ADMIN";

  const sortedJobs = [...jobs].sort((a, b) => {
    if (jobSortBy === "confirmed") {
      return (b.summary?.confirmed_path_count ?? 0) - (a.summary?.confirmed_path_count ?? 0);
    }
    if (jobSortBy === "findings") {
      return (b.summary?.total_findings ?? 0) - (a.summary?.total_findings ?? 0);
    }
    if (jobSortBy === "filename") {
      return a.filename.localeCompare(b.filename);
    }
    return b.created_at - a.created_at;
  });

  async function quickExport(job: CloudJobRecord, fmt: "json" | "html" | "manifest"): Promise<void> {
    setDownloadingId(job.upload_id);
    try {
      const f = await cloudRuntime.downloadJobArtifact(job.upload_id, fmt, authToken);
      triggerBlobDownload(f.filename, f.blob);
      pushToast({ tone: "success", title: `Exported ${f.filename}` });
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Export failed",
        detail: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setDownloadingId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
            Job Queue &amp; Persisted History
          </h1>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
            Search local {backendMode === "browser-native" ? "IndexedDB" : "SQLite"} jobs by filename, upload UUID, or SHA-256 checksum.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {backendMode === "browser-native" && (
            <>
              <button
                type="button"
                onClick={() => void exportBackupBundle()}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
              >
                <Download className="h-3.5 w-3.5" />
                Export Backup
              </button>
              <button
                type="button"
                onClick={() => restoreInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
              >
                <Upload className="h-3.5 w-3.5" />
                Restore Backup
              </button>
              <input
                ref={restoreInputRef}
                type="file"
                accept=".json,application/json"
                aria-label="Restore backup JSON"
                className="sr-only"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = "";
                  if (file) {
                    void file.text().then((txt) => importBackupBundle(txt));
                  }
                }}
              />
              <button
                type="button"
                onClick={() => void clearLocalWorkspace()}
                className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-white px-3 py-1.5 text-xs font-medium text-rose-800 hover:bg-rose-50 dark:bg-slate-900 dark:text-rose-300 dark:hover:bg-rose-950/40"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Clear Local Data
              </button>
            </>
          )}
          <button
            type="button"
            disabled={!canCleanup}
            title={canCleanup ? "Purge expired local uploads and reports" : "Requires ADMIN role"}
            onClick={() => void triggerCleanup()}
            className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-white px-3 py-1.5 text-xs font-medium text-rose-800 hover:bg-rose-50 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-slate-900 dark:text-rose-300 dark:hover:bg-rose-950/40"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Purge Expired Jobs
          </button>
          <button
            type="button"
            onClick={() => void refreshWorkspaceData()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-300 bg-white p-3 dark:border-slate-700 dark:bg-slate-900">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-500" />
          <label htmlFor="jobs-search-input" className="sr-only">
            Search jobs
          </label>
          <input
            id="jobs-search-input"
            type="text"
            value={jobSearchQuery}
            onChange={(e) => {
              setJobFilters(jobStateFilter, e.target.value);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") void refreshWorkspaceData();
            }}
            placeholder="Filter by filename, upload ID, or SHA-256..."
            className="w-full rounded-md border border-slate-300 bg-slate-50 py-1.5 pr-3 pl-8 text-xs text-slate-900 placeholder:text-slate-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-400"
          />
        </div>

        <div className="flex items-center gap-1.5">
          <Filter className="h-3.5 w-3.5 text-slate-500" />
          <label htmlFor="jobs-state-select" className="sr-only">
            Job state filter
          </label>
          <select
            id="jobs-state-select"
            value={jobStateFilter}
            onChange={(e) => {
              setJobFilters(e.target.value, jobSearchQuery);
              void refreshWorkspaceData();
            }}
            className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            {STATE_OPTIONS.map((st) => (
              <option key={st} value={st}>
                State: {st}
              </option>
            ))}
          </select>
          <select
            aria-label="Sort persisted jobs"
            value={jobSortBy}
            onChange={(e) => setJobSortBy(e.target.value as typeof jobSortBy)}
            className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            <option value="newest">Sort: Newest</option>
            <option value="confirmed">Sort: Confirmed Paths</option>
            <option value="findings">Sort: Findings Count</option>
            <option value="filename">Sort: Filename (A-Z)</option>
          </select>
          <button
            type="button"
            onClick={() => void refreshWorkspaceData()}
            className="rounded-md bg-cyan-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600"
          >
            Apply
          </button>
        </div>
      </div>

      {/* Desktop Table */}
      <div className="hidden overflow-hidden rounded-lg border border-slate-300 bg-white md:block dark:border-slate-700 dark:bg-slate-900">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-300 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300">
            <tr>
              <th className="px-4 py-2.5 font-semibold">Plan / Upload ID</th>
              <th className="px-3 py-2.5 font-semibold">Operator</th>
              <th className="px-3 py-2.5 font-semibold">State</th>
              <th className="px-3 py-2.5 font-semibold">Confirmed Paths</th>
              <th className="px-3 py-2.5 font-semibold">Findings</th>
              <th className="px-4 py-2.5 text-right font-semibold">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {sortedJobs.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-600 dark:text-slate-300">
                  No matching jobs found.
                </td>
              </tr>
            ) : (
              sortedJobs.map((job) => (
                <tr
                  key={job.upload_id}
                  className={
                    activeJob?.upload_id === job.upload_id
                      ? "bg-cyan-500/10"
                      : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  }
                >
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2 font-mono font-medium text-slate-900 dark:text-slate-100">
                      <span>{job.filename}</span>
                      {activeJob?.upload_id === job.upload_id && (
                        <span className="rounded bg-cyan-600/20 px-1.5 py-0.5 text-[9px] font-bold text-cyan-800 dark:text-cyan-300">
                          ACTIVE
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                      {job.upload_id}
                    </div>
                    {job.safe_reason && (
                      <div className="mt-1 text-[11px] text-rose-700 dark:text-rose-300">
                        {job.error_code}: {job.safe_reason}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-3 font-mono text-slate-700 dark:text-slate-300">
                    {job.operator_id ?? "local"}
                  </td>
                  <td className="px-3 py-3">
                    <span
                      className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        job.state === "COMPLETED"
                          ? "bg-emerald-500/15 text-emerald-800 dark:text-emerald-300"
                          : job.state === "PROCESSING"
                            ? "bg-cyan-500/15 text-cyan-800 dark:text-cyan-300"
                            : "bg-rose-500/15 text-rose-800 dark:text-rose-300"
                      }`}
                    >
                      {job.state}
                    </span>
                  </td>
                  <td className="px-3 py-3 font-mono text-slate-900 dark:text-slate-100">
                    {job.summary?.confirmed_path_count ?? 0}
                  </td>
                  <td className="px-3 py-3 font-mono text-slate-900 dark:text-slate-100">
                    {job.summary?.total_findings ?? 0}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void openJob(job)}
                        className="inline-flex items-center gap-1 rounded border border-slate-300 px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-600 dark:text-slate-100 dark:hover:bg-slate-700"
                      >
                        <Eye className="h-3 w-3" />
                        Open
                      </button>
                      {job.state === "COMPLETED" && (
                        <>
                          <button
                            type="button"
                            disabled={downloadingId === job.upload_id}
                            onClick={() => void quickExport(job, "html")}
                            className="inline-flex items-center gap-1 rounded border border-slate-300 px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-600 dark:text-slate-100 dark:hover:bg-slate-700"
                          >
                            <Download className="h-3 w-3" />
                            HTML
                          </button>
                          <button
                            type="button"
                            disabled={downloadingId === job.upload_id}
                            onClick={() => void quickExport(job, "json")}
                            className="inline-flex items-center gap-1 rounded border border-slate-300 px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-600 dark:text-slate-100 dark:hover:bg-slate-700"
                          >
                            <Download className="h-3 w-3" />
                            JSON
                          </button>
                          <button
                            type="button"
                            disabled={downloadingId === job.upload_id}
                            onClick={() => void quickExport(job, "manifest")}
                            className="inline-flex items-center gap-1 rounded border border-slate-300 px-2 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-600 dark:text-slate-100 dark:hover:bg-slate-700"
                          >
                            <Download className="h-3 w-3" />
                            Manifest
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Mobile Cards */}
      <div className="space-y-3 md:hidden">
        {sortedJobs.map((job) => (
          <div
            key={job.upload_id}
            className="rounded-lg border border-slate-300 bg-white p-3.5 dark:border-slate-700 dark:bg-slate-900"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="truncate font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {job.filename}
                </div>
                <div className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
                  {job.upload_id}
                </div>
              </div>
              <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                {job.state}
              </span>
            </div>
            <div className="mt-2 flex items-center justify-between text-xs text-slate-600 dark:text-slate-300">
              <span>Confirmed: {job.summary?.confirmed_path_count ?? 0}</span>
              <span>Findings: {job.summary?.total_findings ?? 0}</span>
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void openJob(job)}
                className="rounded border border-slate-300 px-3 py-1 text-xs font-medium text-slate-800 dark:border-slate-600 dark:text-slate-100"
              >
                Open Report
              </button>
              {job.state === "COMPLETED" && (
                <button
                  type="button"
                  onClick={() => void quickExport(job, "html")}
                  className="rounded border border-slate-300 px-3 py-1 text-xs font-medium text-slate-800 dark:border-slate-600 dark:text-slate-100"
                >
                  HTML
                </button>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
