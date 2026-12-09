import { useState } from "react";
import { GitBranch, Network, Search } from "lucide-react";
import { useCloudStore } from "../../app/store";

export function VpcNetworkView() {
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const selectEdge = useCloudStore((s) => s.selectEdge);
  const [query, setQuery] = useState("");
  const [decisionFilter, setDecisionFilter] = useState<"ALL" | "ALLOWED" | "BLOCKED">("ALL");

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
  const q = query.trim().toLowerCase();
  const matchesQuery = (s: string) => !q || s.toLowerCase().includes(q);
  const containers = report.graph.containers.filter((c) =>
    matchesQuery(`${c.kind} ${c.label} ${c.cidr ?? ""}`),
  );
  const allNetEdges = report.graph.edges.filter((e) => e.relation_type === "NETWORK_REACHABLE");
  const allBlockedEdges = report.graph.blocked_edges ?? [];
  const netEdges =
    decisionFilter === "BLOCKED"
      ? []
      : allNetEdges.filter((e) =>
          matchesQuery(`${e.source_id} ${e.target_id} ${e.protocol ?? ""} ${e.port ?? ""} ${e.evidence_summary}`),
        );
  const blockedEdges =
    decisionFilter === "ALLOWED"
      ? []
      : allBlockedEdges.filter((b) =>
          matchesQuery(`${b.source_id} ${b.target_id} ${b.evidence_summary}`),
        );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
            VPC &amp; Network Reachability Investigation (Engine 3)
          </h1>
          <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
            Models VPC CIDRs, route tables/IGWs, subnet NACLs, and Security Group ingress/egress rules.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-56">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-500" />
            <label htmlFor="vpc-filter-input" className="sr-only">
              Filter VPC containers and hops
            </label>
            <input
              id="vpc-filter-input"
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter CIDR, port, SG, or NACL..."
              className="w-full rounded-md border border-slate-300 bg-white py-1.5 pr-3 pl-8 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
          </div>
          <select
            aria-label="Filter network edge decisions"
            value={decisionFilter}
            onChange={(e) => setDecisionFilter(e.target.value as "ALL" | "ALLOWED" | "BLOCKED")}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            <option value="ALL">Edges: ALL</option>
            <option value="ALLOWED">Allowed only</option>
            <option value="BLOCKED">Blocked only</option>
          </select>
        </div>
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
            {allNetEdges.length}
          </div>
        </div>
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <div className="text-[11px] font-semibold text-slate-600 uppercase dark:text-slate-400">
            Blocked Network Hops
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-emerald-700 dark:text-emerald-300">
            {allBlockedEdges.length}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Network Containers ({containers.length})
          </h2>
          <div className="mt-3 space-y-2 text-xs">
            {containers.map((c) => (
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
                <div className="mt-2 flex justify-end">
                  <button
                    type="button"
                    onClick={() => {
                      selectEdge(e.id);
                      setActiveSection("graph");
                    }}
                    className="inline-flex items-center gap-1 text-[11px] font-semibold text-cyan-800 hover:underline dark:text-cyan-300"
                  >
                    <GitBranch className="h-3 w-3" />
                    Inspect in Attack Graph
                  </button>
                </div>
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
                <div className="mt-2 flex justify-end">
                  <button
                    type="button"
                    onClick={() => {
                      selectEdge(b.id);
                      setActiveSection("graph");
                    }}
                    className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-800 hover:underline dark:text-emerald-300"
                  >
                    <GitBranch className="h-3 w-3" />
                    Inspect in Attack Graph
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
