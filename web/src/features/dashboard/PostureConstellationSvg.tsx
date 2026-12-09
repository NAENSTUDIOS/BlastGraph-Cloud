import type { CloudDashboardMetrics, CloudJobRecord } from "../../shared/types/cloudTypes";

export function PostureConstellationSvg({
  metrics,
  recentJobs,
  storageLabel = "IndexedDB",
}: {
  metrics: CloudDashboardMetrics | null;
  recentJobs: CloudJobRecord[];
  storageLabel?: string;
}) {
  const confirmed = metrics?.confirmed_attack_paths ?? 0;
  const potential = metrics?.potential_attack_paths ?? 0;
  const indeterminate = metrics?.indeterminate_attack_paths ?? 0;
  const totalPaths = Math.max(1, confirmed + potential + indeterminate);

  const radius = 56;
  const circumference = 2 * Math.PI * radius;

  const confirmedArc = ((confirmed / totalPaths) * circumference) || 0;
  const potentialArc = ((potential / totalPaths) * circumference) || 0;
  const indetArc = ((indeterminate / totalPaths) * circumference) || 0;

  const completedWithSummary = recentJobs
    .filter((j) => j.state === "COMPLETED" && j.summary)
    .slice(0, 8)
    .reverse();

  const maxTrend = Math.max(
    1,
    ...completedWithSummary.map(
      (j) => (j.summary?.total_findings ?? 0) + (j.summary?.confirmed_path_count ?? 0),
    ),
  );

  return (
    <div className="obsidian-panel grid grid-cols-1 gap-6 rounded-xl border p-5 xl:grid-cols-12">
      {/* Radial Attack-Path Signal Ring */}
      <div className="flex flex-col items-center gap-4 sm:flex-row xl:col-span-5">
        <div className="relative flex h-36 w-36 shrink-0 items-center justify-center">
          <svg
            viewBox="0 0 140 140"
            className="h-full w-full -rotate-90"
            role="img"
            aria-label={`Attack path breakdown: ${confirmed} confirmed, ${potential} potential, ${indeterminate} indeterminate`}
          >
            <circle
              cx="70"
              cy="70"
              r={radius}
              fill="none"
              stroke="currentColor"
              strokeWidth="12"
              className="text-slate-200 dark:text-slate-800"
            />
            {confirmed > 0 && (
              <circle
                cx="70"
                cy="70"
                r={radius}
                fill="none"
                stroke="#F43F5E"
                strokeWidth="12"
                strokeDasharray={`${confirmedArc} ${circumference}`}
                strokeDashoffset={0}
              />
            )}
            {potential > 0 && (
              <circle
                cx="70"
                cy="70"
                r={radius}
                fill="none"
                stroke="#F59E0B"
                strokeWidth="12"
                strokeDasharray={`${potentialArc} ${circumference}`}
                strokeDashoffset={-confirmedArc}
              />
            )}
            {indeterminate > 0 && (
              <circle
                cx="70"
                cy="70"
                r={radius}
                fill="none"
                stroke="#38BDF8"
                strokeWidth="12"
                strokeDasharray={`${indetArc} ${circumference}`}
                strokeDashoffset={-(confirmedArc + potentialArc)}
              />
            )}
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
            <span className="tabular-nums font-mono text-2xl font-bold text-slate-900 dark:text-slate-100">
              {confirmed + potential + indeterminate}
            </span>
            <span className="text-[10px] font-semibold tracking-wider text-slate-600 uppercase dark:text-slate-400">
              Modeled Paths
            </span>
          </div>
        </div>

        <div className="w-full space-y-2 text-xs">
          <div className="text-[11px] font-bold tracking-wider text-slate-600 uppercase dark:text-slate-400">
            Attack-Path Classification
          </div>
          <div className="flex items-center justify-between gap-3 font-mono">
            <span className="flex items-center gap-2 text-rose-700 dark:text-rose-300">
              <span className="h-2.5 w-2.5 rounded-sm bg-rose-500" />
              CONFIRMED_IN_MODEL
            </span>
            <span className="tabular-nums font-bold">{confirmed}</span>
          </div>
          <div className="flex items-center justify-between gap-3 font-mono">
            <span className="flex items-center gap-2 text-amber-700 dark:text-amber-300">
              <span className="h-2.5 w-2.5 rounded-sm bg-amber-500" />
              POTENTIAL
            </span>
            <span className="tabular-nums font-bold">{potential}</span>
          </div>
          <div className="flex items-center justify-between gap-3 font-mono">
            <span className="flex items-center gap-2 text-sky-700 dark:text-sky-300">
              <span className="h-2.5 w-2.5 rounded-sm bg-sky-400" />
              INDETERMINATE
            </span>
            <span className="tabular-nums font-bold">{indeterminate}</span>
          </div>
          <p className="pt-1 text-[11px] text-slate-600 dark:text-slate-400">
            Computed from {storageLabel} persisted job reports only. Unresolved <code className="font-mono">after_unknown</code> edges remain cyan/indeterminate.
          </p>
        </div>
      </div>

      {/* Real Persisted Trend Bars Across Completed Runs */}
      <div className="flex flex-col justify-between border-t border-slate-200 pt-4 xl:col-span-7 xl:border-t-0 xl:border-l xl:pt-0 xl:pl-6 dark:border-slate-800">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-xs font-bold tracking-wider text-slate-800 uppercase dark:text-slate-200">
              Findings &amp; Confirmed Paths Across Recent Jobs
            </div>
            <p className="text-[11px] text-slate-600 dark:text-slate-400">
              Observed per-upload counts from local {storageLabel} history (newest on right).
            </p>
          </div>
          <span className="rounded border border-slate-300 px-2 py-0.5 font-mono text-[10px] text-slate-600 dark:border-slate-700 dark:text-slate-300">
            {completedWithSummary.length} completed sample(s)
          </span>
        </div>

        {completedWithSummary.length === 0 ? (
          <div className="obsidian-card mt-4 rounded-lg border border-dashed p-6 text-center text-xs text-slate-600 dark:text-slate-300">
            No completed jobs persisted yet. Submit a Terraform plan in Upload &amp; Pipeline to populate real telemetry bars.
          </div>
        ) : (
          <div className="mt-4 flex h-32 items-end gap-2.5 border-b border-slate-200 pb-2 dark:border-slate-800">
            {completedWithSummary.map((job) => {
              const findingsCount = job.summary?.total_findings ?? 0;
              const confCount = job.summary?.confirmed_path_count ?? 0;
              const fPct = Math.max(8, Math.round((findingsCount / maxTrend) * 100));
              const cPct = confCount > 0 ? Math.max(8, Math.round((confCount / maxTrend) * 100)) : 0;
              return (
                <div
                  key={job.upload_id}
                  className="flex min-w-0 flex-1 flex-col items-center gap-1"
                  title={`${job.filename}: ${findingsCount} findings, ${confCount} confirmed paths`}
                >
                  <div className="tabular-nums font-mono text-[10px] font-semibold text-slate-700 dark:text-slate-300">
                    {findingsCount}/{confCount}
                  </div>
                  <div className="flex h-20 w-full max-w-[44px] items-end justify-center gap-1">
                    <div
                      className="w-1/2 rounded-t bg-cyan-600 dark:bg-cyan-400"
                      style={{ height: `${fPct}%` }}
                    />
                    {cPct > 0 && (
                      <div
                        className="w-1/2 rounded-t bg-rose-600 dark:bg-rose-500"
                        style={{ height: `${cPct}%` }}
                      />
                    )}
                  </div>
                  <div className="w-full truncate text-center font-mono text-[9px] text-slate-500 dark:text-slate-400">
                    {job.filename.replace(/\.json$/i, "")}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
