import { useMemo, useState } from "react";
import { Download, GitBranch, Info, Layers, RotateCcw, Search, ShieldAlert } from "lucide-react";
import { triggerBlobDownload, useCloudStore } from "../../app/store";
import type { FindingData } from "../../shared/types/cloudTypes";
import { EvidenceInspector } from "../inspector/EvidenceInspector";

function getFindingPathContext(f: FindingData): string | null {
  const pid = typeof f.evidence?.path_id === "string" ? f.evidence.path_id : null;
  const nodes = Array.isArray(f.evidence?.node_ids)
    ? (f.evidence.node_ids as unknown[]).filter((x): x is string => typeof x === "string")
    : [];
  const cleanChain = nodes.map((n) => n.replace(/^asset:/, "")).join(" → ");
  if (pid && cleanChain) {
    return `${pid} (${Math.max(0, nodes.length - 1)} hop${nodes.length - 1 === 1 ? "" : "s"}): ${cleanChain}`;
  }
  return pid;
}

const SEV_RANK: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

const CLASS_RANK: Record<string, number> = {
  CONFIRMED_IN_MODEL: 0,
  POTENTIAL: 1,
  INDETERMINATE: 2,
};

const CONF_RANK: Record<string, number> = {
  HIGH: 0,
  MEDIUM: 1,
  LOW: 2,
};

function escapeCsvCell(raw: string): string {
  const safe = /^[=+\-@]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function FindingsExplorerView() {
  const activeJob = useCloudStore((s) => s.activeJob);
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const simulatedBundle = useCloudStore((s) => s.simulatedBundle);
  const viewMode = useCloudStore((s) => s.viewMode);
  const selectedFindingId = useCloudStore((s) => s.selectedFindingId);
  const selectFinding = useCloudStore((s) => s.selectFinding);
  const selectPath = useCloudStore((s) => s.selectPath);
  const selectNode = useCloudStore((s) => s.selectNode);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const pushToast = useCloudStore((s) => s.pushToast);

  const [search, setSearch] = useState("");
  const [sevFilter, setSevFilter] = useState("ALL");
  const [classFilter, setClassFilter] = useState("ALL");
  const [engineFilter, setEngineFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState<"severity" | "classification" | "confidence" | "resource" | "rule_id">("severity");
  const [groupByClass, setGroupByClass] = useState(false);

  const bundle = viewMode === "simulated" && simulatedBundle ? simulatedBundle : activeBundle;

  const engineOptions = useMemo(() => {
    const engines = new Set<string>();
    for (const f of bundle?.report.findings ?? []) {
      engines.add(f.engine);
    }
    return ["ALL", ...Array.from(engines).sort()];
  }, [bundle]);

  const filtered = useMemo(() => {
    const items = bundle?.report.findings ?? [];
    const q = search.trim().toLowerCase();
    return items
      .filter((f) => (sevFilter === "ALL" ? true : f.severity === sevFilter))
      .filter((f) => (classFilter === "ALL" ? true : f.classification === classFilter))
      .filter((f) => (engineFilter === "ALL" ? true : f.engine === engineFilter))
      .filter((f) =>
        q
          ? f.title.toLowerCase().includes(q) ||
            f.rule_id.toLowerCase().includes(q) ||
            f.explanation.toLowerCase().includes(q) ||
            f.provenance.resource_address.toLowerCase().includes(q) ||
            f.affected_addresses.some((addr) => addr.toLowerCase().includes(q))
          : true,
      )
      .sort((a, b) => {
        if (sortBy === "rule_id") return a.rule_id.localeCompare(b.rule_id);
        if (sortBy === "resource") {
          return a.provenance.resource_address.localeCompare(b.provenance.resource_address);
        }
        if (sortBy === "classification") {
          return (
            (CLASS_RANK[a.classification] ?? 9) - (CLASS_RANK[b.classification] ?? 9) ||
            (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
          );
        }
        if (sortBy === "confidence") {
          return (
            (CONF_RANK[a.confidence] ?? 9) - (CONF_RANK[b.confidence] ?? 9) ||
            (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
          );
        }
        return (
          (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) ||
          (CLASS_RANK[a.classification] ?? 9) - (CLASS_RANK[b.classification] ?? 9)
        );
      });
  }, [bundle, search, sevFilter, classFilter, engineFilter, sortBy]);

  const hasActiveFilter =
    search.trim().length > 0 || sevFilter !== "ALL" || classFilter !== "ALL" || engineFilter !== "ALL";

  function clearFilters(): void {
    setSearch("");
    setSevFilter("ALL");
    setClassFilter("ALL");
    setEngineFilter("ALL");
  }

  function exportFilteredCsv(): void {
    const headers = [
      "finding_id",
      "engine",
      "rule_id",
      "severity",
      "confidence",
      "classification",
      "title",
      "resource_address",
      "json_pointer",
      "recommendation",
    ];
    const lines = [
      headers.join(","),
      ...filtered.map((f) =>
        [
          f.finding_id,
          f.engine,
          f.rule_id,
          f.severity,
          f.confidence,
          f.classification,
          f.title,
          f.provenance.resource_address,
          f.provenance.json_pointer,
          f.recommendation,
        ]
          .map((v) => escapeCsvCell(String(v ?? "")))
          .join(","),
      ),
    ];
    const fname = `${activeJob?.upload_id ?? "blastgraph"}-findings.csv`;
    triggerBlobDownload(fname, new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" }));
    pushToast({ tone: "success", title: `Exported ${filtered.length} finding(s)`, detail: fname });
  }

  if (!bundle) {
    return (
      <div className="rounded-lg border border-slate-300 bg-white p-6 text-center dark:border-slate-700 dark:bg-slate-900">
        <ShieldAlert className="mx-auto h-7 w-7 text-cyan-600 dark:text-cyan-400" />
        <p className="mt-2 text-xs text-slate-600 dark:text-slate-300">
          Load a completed job first to browse security findings and RFC 6901 provenance.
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

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Security Findings Explorer ({filtered.length})
        </h1>
        <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
          Every finding preserves honest semantic classification and exact Terraform JSON Pointers.
        </p>
        <div className="mt-2 inline-flex flex-wrap items-center gap-1.5 rounded border border-slate-300 bg-slate-50 px-2.5 py-1 text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
          <Info className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
          <span>
            <strong>Severity</strong> measures potential impact magnitude; <strong>Confidence / Classification</strong> reflects how resolved vs <code className="font-mono">after_unknown</code> the Terraform attributes are.
          </span>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-300 bg-white p-3 dark:border-slate-700 dark:bg-slate-900">
        <div className="relative min-w-[200px] flex-1">
          <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-500" />
          <label htmlFor="findings-search" className="sr-only">
            Filter findings
          </label>
          <input
            id="findings-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule ID, title, or resource address..."
            className="w-full rounded-md border border-slate-300 bg-slate-50 py-1.5 pr-3 pl-8 text-xs text-slate-900 placeholder:text-slate-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
        </div>

        <select
          aria-label="Filter by severity"
          value={sevFilter}
          onChange={(e) => setSevFilter(e.target.value)}
          className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        >
          {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((s) => (
            <option key={s} value={s}>
              Severity: {s}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by classification"
          value={classFilter}
          onChange={(e) => setClassFilter(e.target.value)}
          className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        >
          {["ALL", "CONFIRMED_IN_MODEL", "POTENTIAL", "INDETERMINATE"].map((c) => (
            <option key={c} value={c}>
              Class: {c}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by engine"
          value={engineFilter}
          onChange={(e) => setEngineFilter(e.target.value)}
          className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        >
          {engineOptions.map((eng) => (
            <option key={eng} value={eng}>
              Engine: {eng}
            </option>
          ))}
        </select>

        <select
          aria-label="Sort findings"
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
          className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        >
          <option value="severity">Sort: Severity</option>
          <option value="classification">Sort: Classification</option>
          <option value="confidence">Sort: Confidence</option>
          <option value="resource">Sort: Resource Address</option>
          <option value="rule_id">Sort: Rule ID</option>
        </select>

        <button
          type="button"
          onClick={() => setGroupByClass((g) => !g)}
          aria-pressed={groupByClass}
          className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1.5 text-xs font-medium ${
            groupByClass
              ? "border-cyan-500 bg-cyan-600 text-white"
              : "border-slate-300 bg-white text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          }`}
        >
          <Layers className="h-3.5 w-3.5" />
          Group
        </button>

        {hasActiveFilter && (
          <button
            type="button"
            onClick={clearFilters}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset
          </button>
        )}

        <button
          type="button"
          disabled={filtered.length === 0}
          onClick={exportFilteredCsv}
          className="inline-flex items-center gap-1 rounded-md border border-cyan-600/40 bg-white px-2.5 py-1.5 text-xs font-semibold text-cyan-800 hover:bg-cyan-50 disabled:opacity-50 dark:bg-slate-800 dark:text-cyan-300 dark:hover:bg-cyan-950/35"
        >
          <Download className="h-3.5 w-3.5" />
          Export CSV
        </button>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="space-y-2 xl:col-span-2">
          {filtered.length === 0 ? (
            <div className="rounded-lg border border-slate-300 bg-white p-6 text-center text-xs text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
              <p>No findings match current filter criteria.</p>
              {hasActiveFilter && (
                <button
                  type="button"
                  onClick={clearFilters}
                  className="mt-3 rounded-md border border-cyan-600/40 px-3 py-1 text-xs font-semibold text-cyan-700 hover:bg-cyan-50 dark:text-cyan-300 dark:hover:bg-cyan-950/30"
                >
                  Clear All Filters
                </button>
              )}
            </div>
          ) : (() => {
            const groups = groupByClass
              ? (["CONFIRMED_IN_MODEL", "POTENTIAL", "INDETERMINATE"] as const)
                  .map((cls) => ({
                    label: cls,
                    items: filtered.filter((f) => f.classification === cls),
                  }))
                  .filter((g) => g.items.length > 0)
              : [{ label: null, items: filtered }];

            return groups.map((grp) => (
              <div key={grp.label ?? "flat"} className="space-y-2">
                {grp.label && (
                  <div className="flex items-center justify-between rounded bg-slate-100 px-3 py-1 font-mono text-[11px] font-bold text-slate-700 dark:bg-slate-800/80 dark:text-slate-200">
                    <span>{grp.label}</span>
                    <span>{grp.items.length}</span>
                  </div>
                )}
                {grp.items.map((f) => {
                  const pathCtx = getFindingPathContext(f);
                  const pid = typeof f.evidence?.path_id === "string" ? f.evidence.path_id : null;
                  const matchedNode = bundle.report.graph.nodes.find(
                    (n) =>
                      n.resource_address === f.provenance.resource_address ||
                      f.affected_addresses.includes(n.resource_address),
                  );
                  const canJumpToGraph = Boolean(pid || matchedNode);

                  return (
                    <div
                      key={f.finding_id}
                      className={`rounded-lg border p-3.5 transition-colors ${
                        selectedFindingId === f.finding_id
                          ? "border-cyan-500 bg-cyan-500/10"
                          : "border-slate-300 bg-white hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800/50"
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => selectFinding(f.finding_id)}
                        className="w-full text-left"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                                f.severity === "CRITICAL"
                                  ? "bg-rose-500/20 text-rose-800 dark:text-rose-200"
                                  : f.severity === "HIGH"
                                    ? "bg-orange-500/20 text-orange-800 dark:text-orange-200"
                                    : "bg-amber-500/20 text-amber-900 dark:text-amber-200"
                              }`}
                            >
                              {f.severity}
                            </span>
                            <span className="font-mono text-[11px] font-semibold text-slate-800 dark:text-slate-200">
                              {f.rule_id}
                            </span>
                            <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                              {f.finding_id} · {f.confidence} conf.
                            </span>
                          </div>
                          <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                            {f.classification}
                          </span>
                        </div>
                        <div className="mt-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {f.title}
                        </div>
                        {pathCtx && (
                          <div className="mt-1 font-mono text-[11px] text-cyan-800 dark:text-cyan-300">
                            {pathCtx}
                          </div>
                        )}
                        <div className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                          {f.provenance.resource_address} · {f.provenance.json_pointer}
                        </div>
                      </button>
                      {canJumpToGraph && (
                        <div className="mt-2 flex justify-end border-t border-slate-200/70 pt-2 dark:border-slate-800">
                          <button
                            type="button"
                            onClick={() => {
                              selectFinding(f.finding_id);
                              if (pid) selectPath(pid);
                              if (matchedNode) selectNode(matchedNode.id);
                              setActiveSection("graph");
                            }}
                            className="inline-flex items-center gap-1 rounded border border-cyan-600/40 px-2 py-0.5 text-[11px] font-medium text-cyan-800 hover:bg-cyan-50 dark:text-cyan-300 dark:hover:bg-cyan-950/35"
                          >
                            <GitBranch className="h-3 w-3" />
                            Inspect in Attack Graph
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ));
          })()}
        </div>

        <EvidenceInspector bundle={bundle} />
      </div>
    </div>
  );
}
