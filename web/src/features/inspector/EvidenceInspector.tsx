import { AlertCircle, CheckCircle2, FileCode2, ShieldCheck, X } from "lucide-react";
import { useCloudStore } from "../../app/store";
import {
  ClassificationPill,
  ConfidencePill,
  ForensicCodeBlock,
  SeverityPill,
} from "../../shared/components/ObsidianPrimitives";
import type { AnalysisBundle } from "../../shared/types/cloudTypes";

export function EvidenceInspector({ bundle }: { bundle: AnalysisBundle }) {
  const selectedNodeId = useCloudStore((s) => s.selectedNodeId);
  const selectedEdgeId = useCloudStore((s) => s.selectedEdgeId);
  const selectedFindingId = useCloudStore((s) => s.selectedFindingId);
  const viewMode = useCloudStore((s) => s.viewMode);
  const simulatedBundle = useCloudStore((s) => s.simulatedBundle);
  const requireAuth = useCloudStore((s) => s.requireAuth);
  const operator = useCloudStore((s) => s.operator);
  const busyAction = useCloudStore((s) => s.busyAction);

  const selectNode = useCloudStore((s) => s.selectNode);
  const selectEdge = useCloudStore((s) => s.selectEdge);
  const selectFinding = useCloudStore((s) => s.selectFinding);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const runSimulation = useCloudStore((s) => s.runSimulation);
  const pushToast = useCloudStore((s) => s.pushToast);

  const report = bundle.report;
  const activeEdges =
    viewMode === "simulated" && simulatedBundle
      ? simulatedBundle.report.remediation.simulated_graph.edges
      : report.graph.edges;
  const blockedEdges =
    viewMode === "simulated" && simulatedBundle
      ? (simulatedBundle.report.remediation.simulated_graph.simulated_blocked_edges ?? [])
      : [];

  const node = selectedNodeId
    ? report.graph.nodes.find((n) => n.id === selectedNodeId) ?? null
    : null;
  const edge = selectedEdgeId
    ? activeEdges.find((e) => e.id === selectedEdgeId) ??
      report.graph.edges.find((e) => e.id === selectedEdgeId) ??
      null
    : null;
  const simBlocked = selectedEdgeId
    ? blockedEdges.find((b) => b.id === selectedEdgeId) ?? null
    : null;
  const finding = selectedFindingId
    ? report.findings.find((f) => f.finding_id === selectedFindingId) ?? null
    : null;

  const canSimulate = !requireAuth || (operator !== null && operator.role !== "AUDITOR");
  const optimalIds = report.remediation?.selected_control_ids ?? [];
  const matchingCand =
    edge !== null
      ? (report.remediation?.candidates ?? []).find((c) => c.target_edge_ids.includes(edge.id)) ?? null
      : (report.remediation?.candidates ?? [])[0] ?? null;

  function onCopied(txt: string) {
    pushToast({
      tone: txt ? "success" : "warning",
      title: txt ? "Copied RFC 6901 JSON Pointer" : "Clipboard unavailable",
      detail: txt || undefined,
    });
  }

  return (
    <aside
      aria-label="Evidence & Provenance Inspector"
      className="obsidian-panel space-y-4 rounded-lg border p-4 text-xs"
    >
      {/* Sticky Inspector Header */}
      <div className="flex items-center justify-between gap-2 border-b border-slate-200 pb-2.5 dark:border-slate-800">
        <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
          <FileCode2 className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
          <span>Evidence &amp; Provenance Inspector</span>
        </div>
        {(node || edge || finding) && (
          <button
            type="button"
            onClick={() => {
              selectNode(null);
              selectEdge(null);
              selectFinding(null);
            }}
            aria-label="Clear selection"
            className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-cyan-700 hover:bg-slate-100 dark:text-cyan-300 dark:hover:bg-slate-800"
          >
            <X className="h-3.5 w-3.5" />
            Clear
          </button>
        )}
      </div>

      {!node && !edge && !finding && (
        <p className="text-slate-600 dark:text-slate-300">
          Click any graph node, attack-path edge, or finding to view its plain-English Tier 1
          summary and RFC 6901 Tier 2 forensic proof.
        </p>
      )}

      {node && (
        <div className="space-y-3">
          <div className="font-mono text-[11px] font-bold text-cyan-700 uppercase dark:text-cyan-300">
            Node · {node.node_type}
          </div>
          <div className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
            {node.resource_address}
          </div>
          <div className="obsidian-card grid grid-cols-2 gap-2 rounded border p-2.5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
            <div>Critical: {node.is_critical ? "Yes" : "No"}</div>
            <div>Entry: {node.is_entry ? "Yes" : "No"}</div>
            <div>VPC: {node.vpc_id ?? "—"}</div>
            <div>Subnet: {node.subnet_id ?? "—"}</div>
            <div>Sensitive: {node.sensitive ? "Yes" : "No"}</div>
            <div>Unknowns: {node.unknown ? "after_unknown present" : "Resolved"}</div>
          </div>
          {(() => {
            const nodeFindings = report.findings.filter(
              (f) =>
                f.provenance.resource_address === node.resource_address ||
                f.affected_addresses.includes(node.resource_address),
            );
            if (nodeFindings.length === 0) return null;
            return (
              <div className="space-y-1.5">
                <div className="text-[10px] font-bold tracking-wider text-slate-600 uppercase dark:text-slate-400">
                  Linked Findings ({nodeFindings.length})
                </div>
                {nodeFindings.map((nf) => (
                  <button
                    key={nf.finding_id}
                    type="button"
                    onClick={() => {
                      selectFinding(nf.finding_id);
                      setActiveSection("findings");
                    }}
                    className="obsidian-card block w-full rounded border px-2.5 py-1.5 text-left hover:border-cyan-500/60"
                  >
                    <div className="font-mono text-[10px] font-bold text-rose-700 dark:text-rose-300">
                      {nf.severity} · {nf.rule_id}
                    </div>
                    <div className="text-[11px] font-medium text-slate-900 dark:text-slate-100">
                      {nf.title}
                    </div>
                  </button>
                ))}
              </div>
            );
          })()}
        </div>
      )}

      {edge && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-1.5">
            <ClassificationPill classification={edge.classification} />
            <ConfidencePill confidence={edge.confidence} />
            {simBlocked && (
              <span className="inline-flex items-center gap-1 rounded border border-emerald-600/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-800 dark:text-emerald-300">
                <CheckCircle2 className="h-3 w-3" /> SIMULATED_BLOCKED
              </span>
            )}
          </div>

          <div className="obsidian-card space-y-2 rounded-md border p-3">
            <div>
              <div className="text-[10px] font-bold tracking-wider text-cyan-800 uppercase dark:text-cyan-300">
                What Happened
              </div>
              <p className="mt-0.5 leading-relaxed text-slate-800 dark:text-slate-200">
                {edge.evidence_summary}
              </p>
            </div>
            <div className="border-t border-slate-200 pt-2 dark:border-slate-800">
              <div className="text-[10px] font-bold tracking-wider text-slate-600 uppercase dark:text-slate-400">
                Relationship Trace
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-slate-900 dark:text-slate-100">
                {edge.source_id} → {edge.target_id} ({edge.relation_type})
              </div>
            </div>
          </div>

          {matchingCand && canSimulate && (
            <div className="rounded-md border border-emerald-600/35 bg-emerald-500/10 p-3">
              <div className="flex items-center justify-between text-[11px] font-bold text-emerald-800 dark:text-emerald-300">
                <span>{matchingCand.control_id}</span>
                <span>Cost {matchingCand.cost_weight}</span>
              </div>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => void runSimulation(optimalIds.length ? optimalIds : [matchingCand.control_id])}
                className="mt-2 flex w-full items-center justify-center gap-1.5 rounded bg-emerald-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-600 disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>Simulate Optimal Fix</span>
              </button>
              <p className="mt-1 text-[10px] text-emerald-900/80 dark:text-emerald-200/80">
                Runs on local solver — zero Terraform or AWS infrastructure modified.
              </p>
            </div>
          )}

          {/* Tier 2 Forensic Proof */}
          <ForensicCodeBlock
            label="Primary RFC 6901 JSON Pointer"
            value={`${edge.provenance.resource_address} :: ${edge.provenance.json_pointer}`}
            onCopied={onCopied}
          />

          {edge.rule_trace.length > 0 && (
            <div>
              <div className="mb-1 text-[10px] font-bold tracking-wider text-slate-600 uppercase dark:text-slate-400">
                Engine Rule Evaluation Trace
              </div>
              <ul className="space-y-1 font-mono text-[11px]">
                {edge.rule_trace.map((r, i) => (
                  <li key={`${r}-${i}`} className="obsidian-code rounded px-2 py-1">
                    {r}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {edge.assumptions.length > 0 && (
            <div className="rounded border border-sky-500/40 bg-sky-50 p-2.5 text-[11px] text-sky-900 dark:bg-sky-950/35 dark:text-sky-200">
              <div className="flex items-center gap-1 font-semibold">
                <AlertCircle className="h-3.5 w-3.5" />
                <span>Modeling Assumptions</span>
              </div>
              <ul className="mt-1 list-disc space-y-0.5 pl-4">
                {edge.assumptions.map((a, i) => (
                  <li key={i}>{a}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {finding && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-1.5">
            <SeverityPill severity={finding.severity} />
            <ConfidencePill confidence={finding.confidence} />
            <ClassificationPill classification={finding.classification} />
          </div>
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            {finding.title}
          </div>
          <div className="obsidian-card space-y-2.5 rounded-md border p-3">
            <div>
              <div className="text-[10px] font-bold tracking-wider text-cyan-800 uppercase dark:text-cyan-300">
                What Happened &amp; Why It Matters
              </div>
              <p className="mt-0.5 leading-relaxed text-slate-700 dark:text-slate-200">
                {finding.explanation}
              </p>
            </div>
            <div className="border-t border-slate-200 pt-2 dark:border-slate-800">
              <div className="text-[10px] font-bold tracking-wider text-emerald-800 uppercase dark:text-emerald-300">
                What To Do Next (Recommendation)
              </div>
              <p className="mt-0.5 leading-relaxed text-slate-800 dark:text-slate-100">
                {finding.recommendation}
              </p>
            </div>
          </div>
          <ForensicCodeBlock
            label="Primary RFC 6901 JSON Pointer"
            value={finding.provenance.json_pointer}
            onCopied={onCopied}
          />
          {finding.affected_addresses.length > 0 && (
            <div className="text-[11px] text-slate-600 dark:text-slate-300">
              <span className="font-semibold text-slate-800 dark:text-slate-200">Affected Resources: </span>
              <span className="font-mono">{finding.affected_addresses.join(", ")}</span>
            </div>
          )}
        </div>
      )}
    </aside>
  );
}
