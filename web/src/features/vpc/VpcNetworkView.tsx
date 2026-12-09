import { Network } from "lucide-react";
import { useCloudStore } from "../../app/store";

export function VpcNetworkView() {
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);

  if (!activeBundle) {
    return (
      <div className="rounded-lg border border-slate-300 bg-white p-6 text-center dark:border-slate-700 dark:bg-slate-900">
        <Network className="mx-auto h-7 w-7 text-cyan-600 dark:text-cyan-400" />
        <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">
          Open a completed analysis job to inspect VPCs, subnets, security groups, and blocked edges.
        </p>
        <button
          type="button"
          onClick={() => setActiveSection("jobs")}
          className="mt-3 rounded-md bg-cyan-700 px-3 py-1.5 text-xs font-semibold text-white"
        >
          Browse Jobs
        </button>
      </div>
    );
  }

  const report = activeBundle.report;
  const netEdges = report.graph.edges.filter((e) => e.relation_type === "NETWORK_REACHABLE");
  const blockedEdges = report.graph.blocked_edges ?? [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          VPC &amp; Network Reachability Investigation (Engine 3)
        </h1>
        <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
          Models VPC CIDRs, route tables/IGWs, subnet NACLs, and Security Group ingress/egress rules.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <div className="text-[11px] font-semibold text-slate-600 uppercase dark:text-slate-400">
            VPC &amp; Subnet Containers
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-slate-100">
            {report.graph.containers.length}
          </div>
        </div>
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <div className="text-[11px] font-semibold text-slate-600 uppercase dark:text-slate-400">
            Allowed Network Hops
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-rose-700 dark:text-rose-300">
            {netEdges.length}
          </div>
        </div>
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <div className="text-[11px] font-semibold text-slate-600 uppercase dark:text-slate-400">
            Blocked Network Hops
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-emerald-700 dark:text-emerald-300">
            {blockedEdges.length}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Network Containers ({report.graph.containers.length})
          </h2>
          <div className="mt-3 space-y-2 text-xs">
            {report.graph.containers.map((c) => (
              <div
                key={c.id}
                className="flex items-center justify-between rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono dark:border-slate-800 dark:bg-slate-950"
              >
                <span className="text-slate-900 dark:text-slate-100">
                  {c.kind.toUpperCase()}: {c.label}
                </span>
                <span className="text-slate-600 dark:text-slate-300">{c.cidr ?? "CIDR unknown"}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Reachability Decisions ({netEdges.length} allowed · {blockedEdges.length} blocked)
          </h2>
          <div className="mt-3 space-y-2 text-xs">
            {netEdges.map((e) => (
              <div
                key={e.id}
                className="rounded border border-rose-500/30 bg-rose-50 p-2.5 dark:bg-rose-950/30"
              >
                <div className="flex justify-between font-mono text-[11px] font-semibold text-rose-900 dark:text-rose-200">
                  <span>{e.protocol ?? "tcp"}/{e.port ?? "*"} · {e.decision}</span>
                  <span>{e.classification}</span>
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-800 dark:text-slate-200">
                  {e.source_id} → {e.target_id}
                </div>
                <p className="mt-1 text-[11px] text-slate-700 dark:text-slate-300">{e.evidence_summary}</p>
              </div>
            ))}
            {blockedEdges.map((b) => (
              <div
                key={b.id}
                className="rounded border border-emerald-500/30 bg-emerald-50 p-2.5 dark:bg-emerald-950/25"
              >
                <div className="font-mono text-[11px] font-semibold text-emerald-900 dark:text-emerald-200">
                  BLOCKED · {b.source_id} → {b.target_id}
                </div>
                <p className="mt-1 text-[11px] text-slate-700 dark:text-slate-300">{b.evidence_summary}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
