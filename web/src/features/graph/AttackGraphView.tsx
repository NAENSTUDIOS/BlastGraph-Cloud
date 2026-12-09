import { useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  Controls,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useNodesInitialized,
  useReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import {
  ArrowRightLeft,
  ChevronLeft,
  ChevronRight,
  Flame,
  GitBranch,
  Pause,
  Play,
  Search,
  TableProperties,
  X,
} from "lucide-react";
import { useCloudStore, type LayerFilter } from "../../app/store";
import { ExecutiveVerdictBanner } from "../../shared/components/ObsidianPrimitives";
import { computeBlastRadiusCone } from "../../shared/utils/graphIntelligence";
import { EvidenceInspector } from "../inspector/EvidenceInspector";
import { BlastGraphNode, SubnetFrameNode, VpcFrameNode } from "./CustomNodes";
import { computeBlastGraphLayout } from "./elkLayout";

const NODE_TYPES = {
  blastNode: BlastGraphNode,
  vpcFrame: VpcFrameNode,
  subnetFrame: SubnetFrameNode,
};

const FILTERS: { id: LayerFilter; label: string }[] = [
  { id: "CONFIRMED_IN_MODEL", label: "Confirmed" },
  { id: "POTENTIAL", label: "Potential" },
  { id: "INDETERMINATE", label: "Indeterminate" },
  { id: "IAM", label: "IAM" },
  { id: "VPC", label: "VPC" },
];

function InnerEmbeddedAttackGraphCanvas({
  freezeForSimulation = false,
  heightClass = "h-[clamp(300px,calc(100vh-390px),520px)]",
}: {
  freezeForSimulation?: boolean;
  heightClass?: string;
}) {
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const simulatedBundle = useCloudStore((s) => s.simulatedBundle);
  const viewMode = useCloudStore((s) => s.viewMode);
  const theme = useCloudStore((s) => s.theme);
  const selectedPathId = useCloudStore((s) => s.selectedPathId);
  const selectedNodeId = useCloudStore((s) => s.selectedNodeId);
  const playbackStepIndex = useCloudStore((s) => s.playbackStepIndex);
  const isPlayingPath = useCloudStore((s) => s.isPlayingPath);
  const activeFilters = useCloudStore((s) => s.activeFilters);
  const layoutDirection = useCloudStore((s) => s.layoutDirection);
  const measuredSizes = useCloudStore((s) => s.measuredSizes);
  const frozenPositions = useCloudStore((s) => s.frozenPositions);

  const setPlaybackStep = useCloudStore((s) => s.setPlaybackStep);
  const setIsPlayingPath = useCloudStore((s) => s.setIsPlayingPath);
  const selectNode = useCloudStore((s) => s.selectNode);
  const selectEdge = useCloudStore((s) => s.selectEdge);
  const updateMeasuredSizes = useCloudStore((s) => s.updateMeasuredSizes);
  const setFrozenPositions = useCloudStore((s) => s.setFrozenPositions);

  const { fitView, getNodes } = useReactFlow();
  const nodesInitialized = useNodesInitialized();
  const canvasWrapperRef = useRef<HTMLDivElement | null>(null);
  const [graphDisplayMode, setGraphDisplayMode] = useState<"canvas" | "table">("canvas");
  const [searchTerm, setSearchTerm] = useState("");
  const [chokeOnly, setChokeOnly] = useState(false);
  const [nodeSortBy, setNodeSortBy] = useState<"critical" | "address" | "type">("critical");
  const [edgeSortBy, setEdgeSortBy] = useState<"class" | "source" | "relation">("class");
  const [rfNodes, setRfNodes] = useState<Node[]>([]);
  const [rfEdges, setRfEdges] = useState<Edge[]>([]);

  const effectiveViewMode = freezeForSimulation ? "simulated" : viewMode;
  const displayBundle =
    effectiveViewMode === "simulated" && simulatedBundle ? simulatedBundle : activeBundle;

  const activePaths = useMemo(
    () =>
      displayBundle
        ? effectiveViewMode === "simulated" && simulatedBundle
          ? simulatedBundle.report.remediation.simulated_graph.paths
          : displayBundle.report.graph.paths
        : [],
    [displayBundle, simulatedBundle, effectiveViewMode],
  );

  const activePath = useMemo(
    () =>
      activePaths.find((p) => p.path_id === selectedPathId) ??
      (selectedPathId ? activePaths[0] ?? null : null),
    [activePaths, selectedPathId],
  );

  const activeStepEdgeId = useMemo(() => {
    if (!activePath || activePath.edge_ids.length === 0) return null;
    const clamped = Math.min(playbackStepIndex, activePath.edge_ids.length - 1);
    return activePath.edge_ids[clamped] ?? null;
  }, [activePath, playbackStepIndex]);

  const severedEdgeIds = useMemo(() => {
    const src = simulatedBundle ?? activeBundle;
    const simGraph = src?.report.remediation?.simulated_graph;
    if (!simGraph) return new Set<string>();
    const blocked = simGraph.simulated_blocked_edges ?? [];
    if (blocked.length > 0) return new Set(blocked.map((e) => e.id));
    const simEdgeIds = new Set(simGraph.edges.map((e) => e.id));
    return new Set(
      (activeBundle?.report.graph.edges ?? [])
        .filter((e) => !simEdgeIds.has(e.id))
        .map((e) => e.id),
    );
  }, [activeBundle, simulatedBundle]);

  const blastCone = useMemo(
    () =>
      activeBundle
        ? computeBlastRadiusCone(selectedNodeId, activeBundle.report.graph.edges)
        : null,
    [activeBundle, selectedNodeId],
  );

  useEffect(() => {
    if (!isPlayingPath || !activePath || activePath.edge_ids.length === 0) return;
    const timer = window.setInterval(() => {
      const st = useCloudStore.getState();
      const next = (st.playbackStepIndex + 1) % activePath.edge_ids.length;
      st.setPlaybackStep(next);
      const nextEid = activePath.edge_ids[next];
      if (nextEid) st.selectEdge(nextEid);
    }, 1700);
    return () => window.clearInterval(timer);
  }, [isPlayingPath, activePath]);

  useEffect(() => {
    let cancelled = false;
    if (!activeBundle) return;
    const baseGraph = activeBundle.report.graph;

    void computeBlastGraphLayout({
      nodes: baseGraph.nodes,
      edges: baseGraph.edges,
      containers: baseGraph.containers,
      paths: activePaths,
      selectedPathId,
      selectedNodeId,
      chokeOnly,
      activeStepEdgeId,
      severedEdgeIds,
      viewMode: effectiveViewMode,
      direction: layoutDirection,
      theme,
      filters: activeFilters,
      measuredSizes,
      frozenPositions: effectiveViewMode === "simulated" ? frozenPositions : null,
    }).then((out) => {
      if (!cancelled) {
        setRfNodes(out.nodes);
        setRfEdges(out.edges);
        const hasAllMeasured =
          baseGraph.nodes.length > 0 &&
          baseGraph.nodes.every((n) => Boolean(measuredSizes[n.id]));
        if (!frozenPositions && hasAllMeasured) {
          setFrozenPositions(out.computedPositions);
        }
      }
    });
    return () => {
      cancelled = true;
    };
  }, [
    activeBundle,
    activePaths,
    effectiveViewMode,
    selectedPathId,
    selectedNodeId,
    chokeOnly,
    activeStepEdgeId,
    severedEdgeIds,
    layoutDirection,
    theme,
    activeFilters,
    measuredSizes,
    frozenPositions,
    setFrozenPositions,
  ]);

  useEffect(() => {
    if (!nodesInitialized || rfNodes.length === 0 || graphDisplayMode !== "canvas") {
      return;
    }
    const id = requestAnimationFrame(() => {
      fitView({ padding: 0.1, maxZoom: 1.08, duration: 0 });
    });
    return () => cancelAnimationFrame(id);
  }, [nodesInitialized, rfNodes.length, graphDisplayMode, fitView, selectedPathId, layoutDirection]);

  useEffect(() => {
    if (!nodesInitialized || rfNodes.length === 0 || graphDisplayMode !== "canvas") return;
    const currentNodes = getNodes();
    let changed = false;
    const nextMeasured: Record<string, { width: number; height: number }> = { ...measuredSizes };
    for (const rn of currentNodes) {
      if (rn.type !== "blastNode") continue;
      const w = rn.measured?.width;
      const h = rn.measured?.height;
      if (typeof w === "number" && typeof h === "number" && w > 0 && h > 0) {
        const prev = nextMeasured[rn.id];
        if (!prev || Math.abs(prev.width - w) > 1 || Math.abs(prev.height - h) > 1) {
          nextMeasured[rn.id] = { width: Math.ceil(w), height: Math.ceil(h) };
          changed = true;
        }
      }
    }
    if (changed) {
      updateMeasuredSizes(nextMeasured);
    }
  }, [nodesInitialized, rfNodes.length, graphDisplayMode, getNodes, measuredSizes, updateMeasuredSizes]);

  useEffect(() => {
    const el = canvasWrapperRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    let frame = 0;
    const obs = new ResizeObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        if (rfNodes.length > 0) {
          fitView({ padding: 0.08, maxZoom: 1.08, duration: 0 });
        }
      });
    });
    obs.observe(el);
    return () => {
      cancelAnimationFrame(frame);
      obs.disconnect();
    };
  }, [rfNodes.length, fitView]);

  if (!activeBundle || !displayBundle) return null;

  const baseNodes = activeBundle.report.graph.nodes;
  const baseEdges = activeBundle.report.graph.edges;
  const q = searchTerm.trim().toLowerCase();
  const filteredTableNodes = (q
    ? baseNodes.filter(
        (n) =>
          n.label.toLowerCase().includes(q) ||
          n.resource_address.toLowerCase().includes(q) ||
          n.resource_type.toLowerCase().includes(q),
      )
    : [...baseNodes]
  ).sort((a, b) => {
    if (nodeSortBy === "address") return a.resource_address.localeCompare(b.resource_address);
    if (nodeSortBy === "type") return a.node_type.localeCompare(b.node_type);
    const aRank = a.is_critical ? 0 : a.is_entry ? 1 : 2;
    const bRank = b.is_critical ? 0 : b.is_entry ? 1 : 2;
    return aRank - bRank || a.resource_address.localeCompare(b.resource_address);
  });
  const classRank = (c: string) => (c === "CONFIRMED_IN_MODEL" ? 0 : c === "POTENTIAL" ? 1 : 2);
  const filteredTableEdges = (q
    ? baseEdges.filter(
        (e) =>
          e.source_id.toLowerCase().includes(q) ||
          e.target_id.toLowerCase().includes(q) ||
          e.evidence_summary.toLowerCase().includes(q),
      )
    : [...baseEdges]
  ).sort((a, b) => {
    if (edgeSortBy === "source") return a.source_id.localeCompare(b.source_id);
    if (edgeSortBy === "relation") return a.relation_type.localeCompare(b.relation_type);
    return classRank(a.classification) - classRank(b.classification) || a.source_id.localeCompare(b.source_id);
  });

  return (
    <div className="space-y-3">
      {/* Compact Canvas Lens Toolbar */}
      <div className="obsidian-panel flex flex-wrap items-center justify-between gap-2 rounded-lg border p-2.5">
        <div className="relative min-w-[190px] flex-1 sm:max-w-xs">
          <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
          <label htmlFor="graph-node-search" className="sr-only">
            Search graph nodes and edges
          </label>
          <input
            id="graph-node-search"
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search node address or edge..."
            className="w-full rounded-md border border-slate-300 bg-slate-50 py-1 pr-7 pl-8 text-xs text-slate-900 placeholder:text-slate-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
          {searchTerm && (
            <button
              type="button"
              onClick={() => setSearchTerm("")}
              aria-label="Clear graph search"
              className="absolute top-1.5 right-2 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => setChokeOnly((c) => !c)}
            aria-pressed={chokeOnly}
            className={`inline-flex items-center gap-1 rounded border px-2.5 py-1 text-[11px] font-medium ${
              chokeOnly
                ? "border-amber-500 bg-amber-600 text-white"
                : "border-slate-300 bg-white text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            }`}
          >
            <Flame className="h-3.5 w-3.5" />
            <span>Choke Points</span>
          </button>

          <button
            type="button"
            onClick={() => setGraphDisplayMode(graphDisplayMode === "canvas" ? "table" : "canvas")}
            className="obsidian-card inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-100 dark:text-slate-100 dark:hover:bg-slate-800"
          >
            <TableProperties className="h-3.5 w-3.5" />
            {graphDisplayMode === "canvas" ? "Accessible Table" : "Graph View"}
          </button>
        </div>
      </div>

      {graphDisplayMode === "canvas" ? (
        <div className="flex flex-col overflow-hidden rounded-lg border border-slate-300 dark:border-slate-700/80">
          {/* Docked Non-Occluding Hop Playback Scrubber above Canvas */}
          {activePath && activePath.edge_ids.length > 0 && (() => {
            const idx = Math.min(playbackStepIndex, activePath.edge_ids.length - 1);
            const curEdgeId = activePath.edge_ids[idx];
            const curEdge = baseEdges.find((e) => e.id === curEdgeId);
            const hopPct = Math.round(((idx + 1) / activePath.edge_ids.length) * 100);
            return (
              <div
                aria-label="Attack path hop playback"
                className="obsidian-panel shrink-0 border-b px-3 py-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="shrink-0 whitespace-nowrap font-mono text-[11px] font-bold text-cyan-700 dark:text-cyan-300">
                      {activePath.path_id}
                    </span>
                    <span className="tabular-nums shrink-0 whitespace-nowrap font-mono text-[11px] font-semibold">
                      Hop {idx + 1} of {activePath.edge_ids.length}
                    </span>
                    {curEdge && (
                      <span className="hidden truncate font-mono text-[10px] text-slate-600 sm:inline dark:text-slate-400">
                        {curEdge.source_id} → {curEdge.target_id}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      aria-label="Previous hop"
                      onClick={() => {
                        const prev = Math.max(0, playbackStepIndex - 1);
                        setPlaybackStep(prev);
                        const eid = activePath.edge_ids[prev];
                        if (eid) selectEdge(eid);
                      }}
                      className="flex h-7 w-7 items-center justify-center rounded border border-slate-300 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                    >
                      <ChevronLeft className="h-4 w-4" />
                    </button>
                    <button
                      type="button"
                      aria-label="Next hop"
                      onClick={() => {
                        const next = Math.min(activePath.edge_ids.length - 1, playbackStepIndex + 1);
                        setPlaybackStep(next);
                        const eid = activePath.edge_ids[next];
                        if (eid) selectEdge(eid);
                      }}
                      className="flex h-7 w-7 items-center justify-center rounded border border-slate-300 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                    >
                      <ChevronRight className="h-4 w-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setIsPlayingPath(!isPlayingPath)}
                      className="flex min-h-[28px] items-center gap-1 rounded bg-cyan-700 px-2.5 py-1 text-xs font-medium text-white hover:bg-cyan-600"
                    >
                      {isPlayingPath ? (
                        <Pause className="h-3.5 w-3.5" />
                      ) : (
                        <Play className="h-3.5 w-3.5" />
                      )}
                      <span>{isPlayingPath ? "Pause" : "Play"}</span>
                    </button>
                  </div>
                </div>
                <div className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className="h-full rounded-full bg-rose-600 dark:bg-rose-500"
                    style={{ width: `${hopPct}%` }}
                  />
                </div>
              </div>
            );
          })()}

          <div
            id="blastgraph-canvas-wrapper"
            ref={canvasWrapperRef}
            className={`obsidian-canvas-grid relative ${heightClass} min-h-[240px] w-full overflow-hidden`}
          >
            <ReactFlow
              colorMode={theme}
              nodes={rfNodes}
              edges={rfEdges}
              nodeTypes={NODE_TYPES}
              fitView
              fitViewOptions={{ padding: 0.1, maxZoom: 1.08 }}
              onNodeClick={(_ev, node) => {
                if (!node.id.startsWith("vpc:") && !node.id.startsWith("subnet:")) {
                  selectNode(node.id);
                }
              }}
              onEdgeClick={(_ev, edge) => selectEdge(edge.id)}
            >
              <Background
                color={theme === "dark" ? "rgba(148,163,184,0.16)" : "rgba(100,116,139,0.28)"}
                gap={18}
              />
              <Controls position="top-right" />
              {!freezeForSimulation && (
                <MiniMap
                  pannable
                  zoomable
                  position="bottom-right"
                  className="!hidden lg:!block !h-20 !w-32 !border-slate-300 !bg-white/95 dark:!border-slate-700 dark:!bg-[#0B101B]/95"
                />
              )}
            </ReactFlow>

            {/* Blast-Radius Cone Status Indicator when a node is selected */}
            {selectedNodeId && blastCone && (
              <div className="obsidian-panel absolute top-3 left-3 z-10 flex items-center gap-2 rounded-md border px-2.5 py-1.5 font-mono text-[11px] shadow-md">
                <span className="h-2 w-2 rounded-full bg-rose-500" />
                <span>
                  Blast Cone: {blastCone.downstreamNodes.size} downstream ·{" "}
                  {blastCone.upstreamNodes.size} upstream
                </span>
                <button
                  type="button"
                  onClick={() => selectNode(null)}
                  className="text-cyan-700 underline dark:text-cyan-300"
                >
                  Reset
                </button>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="obsidian-panel space-y-4 rounded-lg border p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-xs font-semibold tracking-wider text-slate-700 uppercase dark:text-slate-200">
              Graph Nodes ({filteredTableNodes.length})
            </h2>
            <select
              aria-label="Sort graph nodes"
              value={nodeSortBy}
              onChange={(e) => setNodeSortBy(e.target.value as typeof nodeSortBy)}
              className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            >
              <option value="critical">Sort: Criticality</option>
              <option value="address">Sort: Resource Address</option>
              <option value="type">Sort: Node Type</option>
            </select>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-300">
                <tr>
                  <th className="py-1.5 pr-3">Resource</th>
                  <th className="py-1.5 pr-3">Type</th>
                  <th className="py-1.5 pr-3">Flags</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredTableNodes.map((n) => (
                  <tr
                    key={n.id}
                    tabIndex={0}
                    onClick={() => selectNode(n.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        selectNode(n.id);
                      }
                    }}
                    className="cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50"
                  >
                    <td className="py-1.5 pr-3 font-mono text-slate-900 dark:text-slate-100">
                      {n.resource_address}
                    </td>
                    <td className="py-1.5 pr-3 font-mono text-slate-600 dark:text-slate-300">
                      {n.node_type}
                    </td>
                    <td className="py-1.5 pr-3 font-mono text-[11px]">
                      {[n.is_entry && "ENTRY", n.is_critical && "CRITICAL", n.unknown && "UNKNOWN"]
                        .filter(Boolean)
                        .join(", ") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <h2 className="text-xs font-semibold tracking-wider text-slate-700 uppercase dark:text-slate-200">
              Reachability Edges ({filteredTableEdges.length})
            </h2>
            <select
              aria-label="Sort graph edges"
              value={edgeSortBy}
              onChange={(e) => setEdgeSortBy(e.target.value as typeof edgeSortBy)}
              className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            >
              <option value="class">Sort: Classification</option>
              <option value="source">Sort: Source Node</option>
              <option value="relation">Sort: Relation Type</option>
            </select>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-300">
                <tr>
                  <th className="py-1.5 pr-3">Edge</th>
                  <th className="py-1.5 pr-3">Relation</th>
                  <th className="py-1.5 pr-3">Decision / Class</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredTableEdges.map((e) => (
                  <tr
                    key={e.id}
                    tabIndex={0}
                    onClick={() => selectEdge(e.id)}
                    onKeyDown={(ev) => {
                      if (ev.key === "Enter" || ev.key === " ") {
                        ev.preventDefault();
                        selectEdge(e.id);
                      }
                    }}
                    className="cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50"
                  >
                    <td className="px-3 py-2 font-mono text-slate-900 dark:text-slate-100">
                      <div className="break-all sm:break-normal" title={e.id}>
                        {e.source_id} → {e.target_id}
                      </div>
                      <div className="mt-0.5 break-all text-[10px] text-slate-500 dark:text-slate-400">
                        {e.id.replace(/->/g, " → ")}
                      </div>
                    </td>
                    <td className="py-1.5 pr-3 font-mono text-slate-600 dark:text-slate-300">
                      {e.relation_type}
                    </td>
                    <td className="py-1.5 pr-3 font-mono text-[11px]">
                      {effectiveViewMode === "simulated" && severedEdgeIds.has(e.id)
                        ? "SIMULATED_BLOCKED"
                        : e.classification}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

export function EmbeddedAttackGraphCanvas(props: {
  freezeForSimulation?: boolean;
  heightClass?: string;
}) {
  return (
    <ReactFlowProvider>
      <InnerEmbeddedAttackGraphCanvas {...props} />
    </ReactFlowProvider>
  );
}

export function AttackGraphView() {
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const simulatedBundle = useCloudStore((s) => s.simulatedBundle);
  const viewMode = useCloudStore((s) => s.viewMode);
  const selectedPathId = useCloudStore((s) => s.selectedPathId);
  const activeFilters = useCloudStore((s) => s.activeFilters);
  const layoutDirection = useCloudStore((s) => s.layoutDirection);
  const requireAuth = useCloudStore((s) => s.requireAuth);
  const operator = useCloudStore((s) => s.operator);

  const selectPath = useCloudStore((s) => s.selectPath);
  const toggleFilter = useCloudStore((s) => s.toggleFilter);
  const setLayoutDirection = useCloudStore((s) => s.setLayoutDirection);
  const setViewMode = useCloudStore((s) => s.setViewMode);
  const runSimulation = useCloudStore((s) => s.runSimulation);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);

  const displayBundle = viewMode === "simulated" && simulatedBundle ? simulatedBundle : activeBundle;
  const canSimulate = !requireAuth || (operator !== null && operator.role !== "AUDITOR");

  if (!activeBundle || !displayBundle) {
    return (
      <div className="obsidian-panel rounded-lg border p-6 text-center">
        <GitBranch className="mx-auto h-7 w-7 text-cyan-600 dark:text-cyan-400" />
        <h1 className="mt-2 text-base font-semibold text-slate-900 dark:text-slate-100">
          No Active Analysis Report Loaded
        </h1>
        <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
          Submit a Terraform plan or select a completed job from Job History to inspect its attack graph.
        </p>
        <div className="mt-4 flex justify-center gap-2">
          <button
            type="button"
            onClick={() => setActiveSection("intake")}
            className="rounded-md bg-cyan-700 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600"
          >
            Upload Plan
          </button>
          <button
            type="button"
            onClick={() => setActiveSection("jobs")}
            className="obsidian-card rounded-md border px-3.5 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-100"
          >
            Browse Jobs
          </button>
        </div>
      </div>
    );
  }

  const baseNodes = activeBundle.report.graph.nodes;
  const baseEdges = activeBundle.report.graph.edges;
  const activePaths =
    viewMode === "simulated" && simulatedBundle
      ? simulatedBundle.report.remediation.simulated_graph.paths
      : activeBundle.report.graph.paths;

  return (
    <div className="space-y-4">
      <ExecutiveVerdictBanner
        bundle={displayBundle}
        viewMode={viewMode}
        canSimulate={canSimulate && (activeBundle.report.remediation?.candidates?.length ?? 0) > 0}
        onSimulateOptimal={() => {
          const ids = activeBundle.report.remediation?.selected_control_ids ?? [];
          void runSimulation(ids);
        }}
        onSwitchCurrent={() => setViewMode("current")}
        onSelectPath={(pid) => selectPath(pid)}
      />

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Attack Graph Investigation
          </h1>
          <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
            Deterministic Engine 4 reachability model ({baseNodes.length} nodes, {baseEdges.length}{" "}
            edges, {activePaths.length} modeled paths).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {simulatedBundle && (
            <div className="obsidian-panel inline-flex rounded-md border p-0.5">
              <button
                type="button"
                onClick={() => setViewMode("current")}
                className={`rounded px-2.5 py-1 text-xs font-medium ${
                  viewMode === "current"
                    ? "bg-slate-900 text-white dark:bg-cyan-700"
                    : "text-slate-700 dark:text-slate-300"
                }`}
              >
                Current
              </button>
              <button
                type="button"
                onClick={() => setViewMode("simulated")}
                className={`rounded px-2.5 py-1 text-xs font-medium ${
                  viewMode === "simulated"
                    ? "bg-emerald-700 text-white"
                    : "text-slate-700 dark:text-slate-300"
                }`}
              >
                Simulated Fix
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={() => setLayoutDirection(layoutDirection === "LR" ? "TB" : "LR")}
            className="obsidian-panel inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:text-slate-100 dark:hover:bg-slate-800"
          >
            <ArrowRightLeft className="h-3.5 w-3.5" />
            Layout: {layoutDirection}
          </button>
        </div>
      </div>

      {/* Layer Filters */}
      <div className="obsidian-panel flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => toggleFilter(f.id)}
              aria-pressed={activeFilters[f.id]}
              className={`rounded px-2.5 py-1 text-[11px] font-medium ${
                activeFilters[f.id]
                  ? "bg-cyan-700 text-white"
                  : "border border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>

        {activePaths.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <button
              type="button"
              onClick={() => selectPath(null)}
              className={`rounded px-2 py-1 font-mono text-[11px] ${
                selectedPathId === null
                  ? "bg-slate-900 text-white dark:bg-cyan-700"
                  : "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
              }`}
            >
              All Paths ({activePaths.length})
            </button>
            {activePaths.map((p) => (
              <button
                key={p.path_id}
                type="button"
                onClick={() => selectPath(p.path_id)}
                className={`rounded px-2 py-1 font-mono text-[11px] ${
                  selectedPathId === p.path_id
                    ? "bg-rose-600 text-white"
                    : "border border-slate-300 bg-slate-50 text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                }`}
              >
                {p.path_id} ({p.classification})
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-3">
        <div className="xl:col-span-2">
          <EmbeddedAttackGraphCanvas />
        </div>
        <div className="xl:max-h-[clamp(420px,calc(100vh-280px),650px)] xl:overflow-y-auto">
          <EvidenceInspector bundle={displayBundle} />
        </div>
      </div>
    </div>
  );
}
