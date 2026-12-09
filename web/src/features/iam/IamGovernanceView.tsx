import { useState } from "react";
import { AlertTriangle, GitBranch, Search, UserCheck } from "lucide-react";
import { useCloudStore } from "../../app/store";

export function IamGovernanceView() {
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const selectEdge = useCloudStore((s) => s.selectEdge);
  const selectFinding = useCloudStore((s) => s.selectFinding);
  const [query, setQuery] = useState("");

  if (!activeBundle) {
    return (
      <div className="rounded-lg border border-slate-300 bg-white p-6 text-center dark:border-slate-700 dark:bg-slate-900">
        <UserCheck className="mx-auto h-7 w-7 text-cyan-600 dark:text-cyan-400" />
        <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">
          Open a completed analysis job to inspect IAM identities, permissions boundaries, and policy findings.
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
  const iamStatus = report.engine_statuses?.iam;
  const identities = report.graph.nodes.filter((n) => n.node_type === "identity");
  const q = query.trim().toLowerCase();
  const iamEdges = report.graph.edges
    .filter((e) => ["CAN_ACCESS", "ASSUMES", "EXECUTES_AS", "TRUSTS"].includes(e.relation_type))
    .filter((e) =>
      q
        ? e.source_id.toLowerCase().includes(q) ||
          e.target_id.toLowerCase().includes(q) ||
          (e.action ?? "").toLowerCase().includes(q) ||
          e.evidence_summary.toLowerCase().includes(q)
        : true,
    );
  const iamFindings = report.findings
    .filter((f) => f.engine.toLowerCase().includes("iam"))
    .filter((f) =>
      q
        ? f.title.toLowerCase().includes(q) ||
          f.rule_id.toLowerCase().includes(q) ||
          f.provenance.resource_address.toLowerCase().includes(q)
        : true,
    );
  const nonHuman = report.iam_governance?.non_human_identities ?? [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
            IAM Governance Investigation (Engine 2)
          </h1>
          <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
            Models explicit Allow/Deny precedence, permissions boundaries, trust policies, and non-human principals.
          </p>
        </div>
        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-500" />
          <label htmlFor="iam-filter-input" className="sr-only">
            Filter IAM identities and edges
          </label>
          <input
            id="iam-filter-input"
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter principal, action, role, or rule..."
            className="w-full rounded-md border border-slate-300 bg-white py-1.5 pr-3 pl-8 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          />
        </div>
      </div>

      {iamStatus && iamStatus.status !== "EVALUATED" && (
        <div className="rounded-lg border border-amber-500/60 bg-amber-50 p-4 text-xs text-amber-950 dark:bg-amber-950/40 dark:text-amber-200">
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4" />
            <span>Engine 2 Status: {iamStatus.status}</span>
          </div>
          <p className="mt-1">{iamStatus.reason}</p>
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <div className="text-[11px] font-semibold text-slate-600 uppercase dark:text-slate-400">
            IAM Principals Modeled
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-slate-100">
            {report.resource_summary.identities_count}
          </div>
        </div>
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <div className="text-[11px] font-semibold text-slate-600 uppercase dark:text-slate-400">
            IAM Edges Modeled
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-slate-100">
            {iamEdges.length}
          </div>
        </div>
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <div className="text-[11px] font-semibold text-slate-600 uppercase dark:text-slate-400">
            Non-Human Identities
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-slate-100">
            {nonHuman.length}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Identity &amp; Policy Reachability Edges ({iamEdges.length})
          </h2>
          {iamEdges.length === 0 ? (
            <p className="mt-3 text-xs text-slate-600 dark:text-slate-300">
              No IAM access/assume-role edges present in this plan.
            </p>
          ) : (
            <ul className="mt-3 space-y-2 text-xs">
              {iamEdges.map((e) => (
                <li
                  key={e.id}
                  className="rounded border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950"
                >
                  <div className="flex justify-between font-mono text-[11px]">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {e.relation_type} · {e.action ?? "*"}
                    </span>
                    <span className="text-cyan-700 dark:text-cyan-300">{e.classification}</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                    {e.source_id} → {e.target_id}
                  </div>
                  <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-300">
                    {e.evidence_summary}
                  </p>
                  <div className="mt-2 flex justify-end">
                    <button
                      type="button"
                      onClick={() => {
                        selectEdge(e.id);
                        setActiveSection("graph");
                      }}
                      className="inline-flex items-center gap-1 text-[11px] font-semibold text-cyan-700 hover:underline dark:text-cyan-300"
                    >
                      <GitBranch className="h-3 w-3" />
                      Inspect in Attack Graph
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            IAM Findings &amp; Principals ({identities.length} node(s), {iamFindings.length} finding(s))
          </h2>
          {iamFindings.length === 0 ? (
            <p className="mt-3 text-xs text-slate-600 dark:text-slate-300">
              Zero IAM findings emitted. Check Engine 2 status above before treating absence of findings
              as clearance.
            </p>
          ) : (
            <ul className="mt-3 space-y-2 text-xs">
              {iamFindings.map((f) => (
                <li
                  key={f.finding_id}
                  className="rounded border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950"
                >
                  <div className="font-mono text-[11px] font-semibold text-rose-700 dark:text-rose-300">
                    {f.rule_id} · {f.severity} · {f.classification}
                  </div>
                  <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                    {f.title}
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                    {f.provenance.resource_address} ({f.provenance.json_pointer})
                  </div>
                  <div className="mt-2 flex justify-end">
                    <button
                      type="button"
                      onClick={() => {
                        selectFinding(f.finding_id);
                        setActiveSection("findings");
                      }}
                      className="text-[11px] font-semibold text-cyan-700 hover:underline dark:text-cyan-300"
                    >
                      Open in Findings Explorer →
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {nonHuman.length > 0 && (
        <div className="rounded-lg border border-slate-300 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Non-Human Identities &amp; Service Principals ({nonHuman.length})
          </h2>
          <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-2">
            {nonHuman.map((nh, idx) => (
              <div
                key={idx}
                className="rounded border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200"
              >
                {JSON.stringify(nh)}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
