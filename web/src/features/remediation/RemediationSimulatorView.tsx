import { useMemo, useState } from "react";
import { CheckSquare, Code2, Copy, Download, Info, Play, RotateCcw, Search, SlidersHorizontal, Square } from "lucide-react";
import { triggerBlobDownload, useCloudStore } from "../../app/store";
import { ExecutiveVerdictBanner } from "../../shared/components/ObsidianPrimitives";
import { EmbeddedAttackGraphCanvas } from "../graph/AttackGraphView";

export function RemediationSimulatorView() {
  const activeJob = useCloudStore((s) => s.activeJob);
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const simulatedBundle = useCloudStore((s) => s.simulatedBundle);
  const selectedControlIds = useCloudStore((s) => s.selectedControlIds);
  const requireAuth = useCloudStore((s) => s.requireAuth);
  const operator = useCloudStore((s) => s.operator);
  const busyAction = useCloudStore((s) => s.busyAction);
  const runSimulation = useCloudStore((s) => s.runSimulation);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const pushToast = useCloudStore((s) => s.pushToast);

  const [expandedPatchId, setExpandedPatchId] = useState<string | null>(null);
  const [controlQuery, setControlQuery] = useState("");
  const [controlSort, setControlSort] = useState<"paths" | "cost" | "active" | "id">("paths");

  if (!activeBundle) {
    return (
      <div className="obsidian-panel rounded-lg border p-6 text-center">
        <SlidersHorizontal className="mx-auto h-7 w-7 text-cyan-600 dark:text-cyan-400" />
        <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">
          Open a completed analysis job to simulate Engine 5 remediation controls.
        </p>
        <button
          type="button"
          onClick={() => setActiveSection("jobs")}
          className="mt-3 rounded-md bg-cyan-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600"
        >
          Browse Jobs
        </button>
      </div>
    );
  }

  const isExternalImport = Boolean(activeJob?.upload_id.startsWith("external-"));
  const canSimulate =
    (!requireAuth || (operator !== null && operator.role !== "AUDITOR")) && !isExternalImport;
  const baseRem = activeBundle.report.remediation;
  const activeRem = simulatedBundle?.report.remediation ?? baseRem;
  const candidates = baseRem.candidates ?? [];

  const optimalKey = [...(baseRem.selected_control_ids ?? [])].sort().join("|");
  const currentKey = [...selectedControlIds].sort().join("|");
  const displaySolverStatus =
    simulatedBundle && baseRem.status === "OPTIMAL" && currentKey === optimalKey && optimalKey.length > 0
      ? "OPTIMAL"
      : activeRem.status;

  const beforePaths =
    activeBundle.report.graph.confirmed_path_count ??
    activeBundle.report.graph.paths.filter((p) => p.classification === "CONFIRMED_IN_MODEL").length;
  const afterPaths =
    activeRem.simulated_graph.confirmed_path_count ??
    activeRem.simulated_graph.paths.filter((p) => p.classification === "CONFIRMED_IN_MODEL").length;

  const afterIndet =
    activeRem.simulated_graph.indeterminate_path_count ??
    activeRem.simulated_graph.paths.filter((p) => p.classification === "INDETERMINATE").length;

  const reductionPct =
    beforePaths > 0 ? Math.round(((beforePaths - afterPaths) / beforePaths) * 100) : 100;

  function toggleControl(controlId: string): void {
    const next = selectedControlIds.includes(controlId)
      ? selectedControlIds.filter((c) => c !== controlId)
      : [...selectedControlIds, controlId];
    void runSimulation(next);
  }

  const effectiveBundle = simulatedBundle ?? activeBundle;

  const visibleCandidates = useMemo(() => {
    const q = controlQuery.trim().toLowerCase();
    return candidates
      .filter((c) =>
        q
          ? c.control_id.toLowerCase().includes(q) ||
            c.title.toLowerCase().includes(q) ||
            c.target_resource.toLowerCase().includes(q) ||
            c.control_type.toLowerCase().includes(q) ||
            c.covered_path_ids.some((pid) => pid.toLowerCase().includes(q))
          : true,
      )
      .sort((a, b) => {
        if (controlSort === "cost") return a.cost_weight - b.cost_weight || b.covered_path_ids.length - a.covered_path_ids.length;
        if (controlSort === "id") return a.control_id.localeCompare(b.control_id);
        if (controlSort === "active") {
          const aSel = selectedControlIds.includes(a.control_id) ? 0 : 1;
          const bSel = selectedControlIds.includes(b.control_id) ? 0 : 1;
          return aSel - bSel || b.covered_path_ids.length - a.covered_path_ids.length;
        }
        return b.covered_path_ids.length - a.covered_path_ids.length || a.cost_weight - b.cost_weight;
      });
  }, [candidates, controlQuery, controlSort, selectedControlIds]);

  function exportRemediationPlan(): void {
    const payload = {
      schema: "blastgraph-remediation-plan-v1",
      simulation_only: true,
      source_file: activeJob?.filename ?? "plan.json",
      solver_status: displaySolverStatus,
      total_cost: activeRem.total_cost,
      confirmed_paths_before: beforePaths,
      confirmed_paths_after: afterPaths,
      selected_control_ids: selectedControlIds,
      broken_path_ids: activeRem.broken_path_ids,
      residual_path_ids: activeRem.residual_path_ids,
      selected_controls: candidates.filter((c) => selectedControlIds.includes(c.control_id)),
    };
    const fname = `${activeJob?.upload_id ?? "blastgraph"}-remediation-plan.json`;
    triggerBlobDownload(fname, new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }));
    pushToast({ tone: "success", title: `Exported ${fname}`, detail: `${selectedControlIds.length} active control(s) saved.` });
  }

  return (
    <div className="space-y-4">
      <ExecutiveVerdictBanner
        bundle={effectiveBundle}
        viewMode="simulated"
        canSimulate={canSimulate && candidates.length > 0}
        onSimulateOptimal={() => void runSimulation(baseRem.selected_control_ids ?? [])}
      />

      {/* Solver Header + Delta Metrics */}
      <div className="obsidian-panel flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              Remediation Cut-Set Diff Sandbox
            </h1>
            <span className="rounded border border-emerald-600/35 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-800 dark:text-emerald-300">
              SOLVER: {displaySolverStatus} · Cost {activeRem.total_cost}
            </span>
            <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-bold text-amber-800 dark:text-amber-300">
              SIMULATION ONLY — NO INFRASTRUCTURE MODIFIED
            </span>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-300">
            {activeRem.status_reason} · Before → After:{" "}
            <strong className="font-mono text-emerald-700 dark:text-emerald-300">
              {beforePaths} → {afterPaths} ({reductionPct}% reduced)
            </strong>{" "}
            · Broken: {activeRem.broken_path_ids.length} · Residual Targeted:{" "}
            {activeRem.residual_path_ids.length} · Indeterminate: {afterIndet}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!canSimulate || busyAction !== null}
            onClick={() => void runSimulation([])}
            className="obsidian-card rounded-md border px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50 dark:text-slate-100 dark:hover:bg-slate-800"
          >
            Clear All
          </button>
          <button
            type="button"
            disabled={!canSimulate || busyAction !== null}
            onClick={() => void runSimulation(baseRem.selected_control_ids ?? [])}
            className="obsidian-card inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50 dark:text-slate-100 dark:hover:bg-slate-800"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset Optimal
          </button>
          <button
            type="button"
            disabled={!canSimulate || busyAction !== null}
            onClick={() => void runSimulation(selectedControlIds)}
            className="inline-flex items-center gap-1.5 rounded-md bg-cyan-700 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            Re-Run Simulation
          </button>
          <button
            type="button"
            onClick={exportRemediationPlan}
            className="obsidian-card inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:text-slate-100 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            Export Fixes
          </button>
        </div>
      </div>

      {/* Live Split Sandbox: Cut-Set Control Deck (Left 5) + Live Severed Attack Topology (Right 7) */}
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-12">
        <div className="space-y-3 xl:col-span-5 xl:max-h-[clamp(440px,calc(100vh-250px),660px)] xl:overflow-y-auto xl:pr-1">
          <div className="flex items-center justify-between px-1 text-xs font-semibold text-slate-700 dark:text-slate-300">
            <span>Candidate Controls ({selectedControlIds.length} / {candidates.length} active)</span>
            <span className="font-mono text-[11px] text-emerald-700 dark:text-emerald-300">
              Verified: {activeRem.re_simulation_verified ? "Yes" : "Pending"}
            </span>
          </div>

          {candidates.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 px-0.5">
              <div className="relative min-w-[150px] flex-1">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
                <label htmlFor="rem-control-search" className="sr-only">
                  Filter candidate controls
                </label>
                <input
                  id="rem-control-search"
                  type="text"
                  value={controlQuery}
                  onChange={(e) => setControlQuery(e.target.value)}
                  placeholder="Filter controls, path, resource..."
                  className="w-full rounded-md border border-slate-300 bg-white py-1 pr-2.5 pl-8 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </div>
              <select
                aria-label="Sort remediation controls"
                value={controlSort}
                onChange={(e) => setControlSort(e.target.value as typeof controlSort)}
                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              >
                <option value="paths">Sort: Most Paths Broken</option>
                <option value="cost">Sort: Lowest Cost</option>
                <option value="active">Sort: Active First</option>
                <option value="id">Sort: Control ID</option>
              </select>
            </div>
          )}

          {visibleCandidates.length === 0 ? (
            <div className="obsidian-panel rounded-lg border p-6 text-center text-xs text-slate-600 dark:text-slate-300">
              {candidates.length === 0
                ? "Zero remediation candidates required for this modeled baseline."
                : "No remediation controls match your search query."}
            </div>
          ) : (
            visibleCandidates.map((cand) => {
              const isSelected = selectedControlIds.includes(cand.control_id);
              const hasCoveredPaths = cand.covered_path_ids.length > 0;
              const disabled = !canSimulate || !hasCoveredPaths || busyAction !== null;
              const patchOpen = expandedPatchId === cand.control_id;

              return (
                <div
                  key={cand.control_id}
                  className={`rounded-xl border p-3.5 ${
                    isSelected
                      ? "border-emerald-500/60 bg-emerald-50/70 dark:bg-emerald-950/25"
                      : "obsidian-panel"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <button
                      type="button"
                      disabled={disabled}
                      onClick={() => toggleControl(cand.control_id)}
                      className="flex flex-1 items-start gap-2.5 text-left disabled:cursor-not-allowed disabled:opacity-65"
                    >
                      {isSelected ? (
                        <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Square className="mt-0.5 h-4 w-4 shrink-0 text-slate-500 dark:text-slate-400" />
                      )}
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono text-[11px] font-bold text-slate-900 dark:text-slate-100">
                            {cand.control_id}
                          </span>
                          <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                            {cand.control_type} · Cost {cand.cost_weight}
                          </span>
                        </div>
                        <div className="mt-1 text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {cand.title}
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
                          {cand.rationale}
                        </p>
                      </div>
                    </button>
                  </div>

                  <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/70 pt-2 font-mono text-[10px] text-slate-600 dark:border-slate-800 dark:text-slate-400">
                    <span>
                      {cand.target_resource} · Breaks {cand.covered_path_ids.length} path(s)
                    </span>
                    <button
                      type="button"
                      onClick={() => setExpandedPatchId(patchOpen ? null : cand.control_id)}
                      className="inline-flex items-center gap-1 rounded border border-slate-300 px-2 py-0.5 text-cyan-800 hover:bg-slate-100 dark:border-slate-700 dark:text-cyan-300 dark:hover:bg-slate-800"
                    >
                      <Code2 className="h-3 w-3" />
                      {patchOpen ? "Hide Patch" : "Inspect Config Patch"}
                    </button>
                  </div>

                  {patchOpen && (
                    <div className="mt-2 space-y-1.5">
                      <div className="flex justify-end">
                        <button
                          type="button"
                          onClick={() => {
                            const txt = JSON.stringify(cand.simulated_patch, null, 2);
                            void navigator.clipboard?.writeText(txt).then(() =>
                              pushToast({ tone: "success", title: `Copied ${cand.control_id} patch` }),
                            );
                          }}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 px-2 py-0.5 text-[10px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                        >
                          <Copy className="h-3 w-3" />
                          Copy Patch JSON
                        </button>
                      </div>
                      <pre className="obsidian-code max-h-40 overflow-auto rounded p-2.5 font-mono text-[10px]">
                        {JSON.stringify(cand.simulated_patch, null, 2)}
                      </pre>
                    </div>
                  )}

                  {!hasCoveredPaths && (
                    <div className="obsidian-card mt-2 flex items-center gap-1.5 rounded border px-2.5 py-1.5 text-[11px] text-slate-700 dark:text-slate-300">
                      <Info className="h-3.5 w-3.5 shrink-0" />
                      <span>
                        Control disabled: no active attack path edges remain targeted by this control in
                        the baseline model.
                      </span>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        <div className="xl:col-span-7">
          <EmbeddedAttackGraphCanvas
            freezeForSimulation
            heightClass="h-[clamp(360px,calc(100vh-300px),580px)]"
          />
        </div>
      </div>
    </div>
  );
}
