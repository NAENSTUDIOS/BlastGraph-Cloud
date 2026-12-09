import { useState } from "react";
import { Activity, GitBranch } from "lucide-react";
import { useCloudStore } from "../../app/store";
import type { DetectionStatus } from "../../shared/types/cloudTypes";

function StatusCell({ status }: { status: DetectionStatus }) {
  const tone =
    status === "COVERED"
      ? "bg-emerald-500/15 text-emerald-800 border-emerald-600/40 dark:text-emerald-300"
      : status === "PARTIAL"
        ? "bg-amber-500/15 text-amber-800 border-amber-600/40 dark:text-amber-300"
        : status === "NOT_COVERED"
          ? "bg-rose-500/15 text-rose-800 border-rose-600/40 dark:text-rose-300"
          : "bg-slate-500/15 text-slate-700 border-slate-500/40 dark:text-slate-300";
  return (
    <span
      className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${tone}`}
    >
      {status}
    </span>
  );
}

export function DetectionMatrixView() {
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const selectEdge = useCloudStore((s) => s.selectEdge);
  const [statusFilter, setStatusFilter] = useState<"ALL" | DetectionStatus>("ALL");

  if (!activeBundle) {
    return (
      <div className="obsidian-panel rounded-lg border p-6 text-center">
        <Activity className="mx-auto h-7 w-7 text-cyan-600 dark:text-cyan-400" />
        <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">
          Run or open a completed job to view the Engine 6 Detection Coverage Matrix.
        </p>
        <button
          type="button"
          onClick={() => setActiveSection("intake")}
          className="mt-3 rounded-md bg-cyan-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600"
        >
          Go to Upload &amp; Pipeline
        </button>
      </div>
    );
  }

  const { report } = activeBundle;
  const detStatus =
    report.engine_statuses?.detection?.status ??
    (report.detection_matrix.evaluated ? "EVALUATED" : "NOT_EVALUATED");
  const badgeTone =
    detStatus === "EVALUATED"
      ? "border-cyan-600/40 bg-cyan-500/15 text-cyan-800 dark:text-cyan-300"
      : detStatus === "FAILED"
        ? "border-rose-600/40 bg-rose-500/15 text-rose-800 dark:text-rose-300"
        : "border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300";
  const badgeLabel =
    detStatus === "EVALUATED"
      ? "TELEMETRY EVALUATED"
      : detStatus === "FAILED"
        ? "EVALUATION FAILED (MALFORMED FIXTURE)"
        : detStatus === "NOT_APPLICABLE"
          ? "NOT_APPLICABLE (0 EDGES)"
          : "NOT_EVALUATED (NO FIXTURE)";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            2D Detection Telemetry Coverage Matrix
          </h1>
          <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
            {report.detection_matrix.status_reason ??
              "Evaluates modeled attack hops against supplied synthetic CloudTrail, VPC Flow Log, and detection rule fixtures."}
          </p>
        </div>
        <span className={`rounded border px-2.5 py-1 font-mono text-[11px] font-bold ${badgeTone}`}>
          {badgeLabel}
        </span>
      </div>

      <section className="obsidian-panel space-y-3 rounded-xl border p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            {(["ALL", "NOT_COVERED", "PARTIAL", "COVERED", "NOT_EVALUATED"] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`rounded border px-2 py-0.5 font-mono font-semibold ${
                  statusFilter === st
                    ? "border-cyan-500 bg-cyan-500/15 text-cyan-800 dark:text-cyan-300"
                    : "border-slate-300 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
                }`}
              >
                {st}
              </button>
            ))}
          </div>
          <span className="font-mono text-[11px] text-slate-600 dark:text-slate-400">
            Showing{" "}
            {
              report.detection_matrix.rows.filter((r) =>
                statusFilter === "ALL" ? true : r.overall_status === statusFilter,
              ).length
            }{" "}
            of {report.detection_matrix.rows.length} hop(s)
          </span>
        </div>
        <div className="overflow-x-auto rounded border border-slate-200 dark:border-slate-800">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-100 text-[11px] text-slate-700 uppercase dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
              <tr>
                <th scope="col" className="px-3 py-2">Attack Edge / Hop</th>
                <th scope="col" className="px-3 py-2">Action / Port</th>
                <th scope="col" className="px-3 py-2">Mgmt Events</th>
                <th scope="col" className="px-3 py-2">Data Events</th>
                <th scope="col" className="px-3 py-2">Req. Fields</th>
                <th scope="col" className="px-3 py-2">Rules</th>
                <th scope="col" className="px-3 py-2">Overall</th>
                <th scope="col" className="px-3 py-2 text-right">Graph</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {(() => {
                const visibleRows = report.detection_matrix.rows.filter((r) =>
                  statusFilter === "ALL" ? true : r.overall_status === statusFilter,
                );
                if (visibleRows.length === 0) {
                  return (
                    <tr>
                      <td colSpan={8} className="px-4 py-6 text-center text-slate-600 dark:text-slate-400">
                        {report.detection_matrix.rows.length === 0
                          ? "No active attack edges present in this model."
                          : "No hops match the selected detection status filter."}
                      </td>
                    </tr>
                  );
                }
                return visibleRows.map((row) => (
                  <tr key={row.edge_id} className="hover:bg-slate-50 dark:hover:bg-slate-900/50">
                    <td className="px-3 py-2 font-mono text-[11px] break-all text-slate-900 dark:text-slate-100">
                      {row.edge_id}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-cyan-800 dark:text-cyan-300">
                      {row.action_or_protocol}
                    </td>
                    <td className="px-3 py-2">
                      <StatusCell status={row.management_event_status} />
                    </td>
                    <td className="px-3 py-2">
                      <StatusCell status={row.data_event_status} />
                    </td>
                    <td className="px-3 py-2">
                      <StatusCell status={row.required_fields_status} />
                    </td>
                    <td className="px-3 py-2">
                      <StatusCell status={row.rule_status} />
                    </td>
                    <td className="px-3 py-2">
                      <StatusCell status={row.overall_status} />
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        type="button"
                        onClick={() => {
                          selectEdge(row.edge_id);
                          setActiveSection("graph");
                        }}
                        className="inline-flex items-center gap-1 text-[11px] font-semibold text-cyan-700 hover:underline dark:text-cyan-300"
                      >
                        <GitBranch className="h-3 w-3" />
                        Graph
                      </button>
                    </td>
                  </tr>
                ));
              })()}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
