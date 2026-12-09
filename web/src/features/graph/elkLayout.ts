import type { ElkNode } from "elkjs/lib/elk.bundled.js";
import type { Edge, Node } from "@xyflow/react";
import type { LayerFilter, NodePosition } from "../../app/store";
import { computeBlastRadiusCone, computeChokePoints } from "../../shared/utils/graphIntelligence";
import type {
  AttackPathData,
  GraphContainerData,
  GraphEdgeData,
  GraphNodeData,
} from "../../shared/types/cloudTypes";

let elkInstancePromise: Promise<{ layout: (g: ElkNode) => Promise<ElkNode> }> | null = null;
async function getElk() {
  if (!elkInstancePromise) {
    elkInstancePromise = import("elkjs/lib/elk.bundled.js").then(
      (mod) => new mod.default() as unknown as { layout: (g: ElkNode) => Promise<ElkNode> },
    );
  }
  return elkInstancePromise;
}

export interface LayoutInput {
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  containers: GraphContainerData[];
  paths: AttackPathData[];
  selectedPathId: string | null;
  selectedNodeId?: string | null;
  chokeOnly?: boolean;
  activeStepEdgeId: string | null;
  severedEdgeIds: Set<string>;
  viewMode: "current" | "simulated";
  direction: "LR" | "TB";
  theme?: "dark" | "light";
  filters: Record<LayerFilter, boolean>;
  measuredSizes: Record<string, { width: number; height: number }>;
  frozenPositions: Record<string, NodePosition> | null;
}

export interface LayoutOutput {
  nodes: Node[];
  edges: Edge[];
  computedPositions: Record<string, NodePosition>;
}

const DEFAULT_NODE_WIDTH = 240;
const DEFAULT_NODE_HEIGHT = 128;

function edgePassesFilter(edge: GraphEdgeData, filters: Record<LayerFilter, boolean>): boolean {
  if (!filters[edge.classification]) return false;
  if (edge.relation_type === "NETWORK_REACHABLE" && !filters.VPC) return false;
  if (
    (edge.relation_type === "CAN_ACCESS" ||
      edge.relation_type === "ASSUMES" ||
      edge.relation_type === "EXECUTES_AS" ||
      edge.relation_type === "TRUSTS") &&
    !filters.IAM
  ) {
    return false;
  }
  return true;
}

export async function computeBlastGraphLayout(input: LayoutInput): Promise<LayoutOutput> {
  const isLight = input.theme === "light";
  const activePath = input.paths.find((p) => p.path_id === input.selectedPathId) ?? null;
  const cone = computeBlastRadiusCone(input.selectedNodeId ?? null, input.edges);
  const choke = computeChokePoints(input.paths);
  const useConeMask = Boolean(input.selectedNodeId && cone.coneNodes.size > 0);

  const highlightedNodeIds = new Set(activePath?.node_ids ?? []);
  const highlightedEdgeIds = new Set(activePath?.edge_ids ?? []);

  const confirmedPathNodeIds = new Set<string>();
  for (const p of input.paths) {
    if (p.classification === "CONFIRMED_IN_MODEL") {
      for (const nid of p.node_ids) confirmedPathNodeIds.add(nid);
    }
  }

  const visibleEdges = input.edges.filter((e) => edgePassesFilter(e, input.filters));

  const flowEdges: Edge[] = visibleEdges.map((rel) => {
    const isSevered = input.viewMode === "simulated" && input.severedEdgeIds.has(rel.id);
    const isPathDimmed = activePath !== null && !highlightedEdgeIds.has(rel.id);
    const isConeDimmed = useConeMask && !cone.coneEdges.has(rel.id);
    const isChokeDimmed = Boolean(input.chokeOnly) && !choke.bottleneckEdgeIds.has(rel.id);
    const isDimmed = isPathDimmed || isConeDimmed || isChokeDimmed;
    const isActiveStep = input.activeStepEdgeId === rel.id;
    const edgeChoke = choke.edgePathCounts.get(rel.id) ?? 0;

    let stroke = isLight ? "#0284C7" : "#38BDF8";
    let dasharray: string | undefined = "3 5";
    let animated = false;
    let labelSuffix = "";
    let pillText = isLight ? "#0369A1" : "#7DD3FC";
    let pillBg = isLight ? "#F0F9FF" : "#070B14";

    if (isSevered) {
      stroke = isLight ? "#059669" : "#10B981";
      dasharray = "6 4";
      labelSuffix = " · BLOCKED";
      pillText = isLight ? "#065F46" : "#6EE7B7";
      pillBg = isLight ? "#ECFDF5" : "#062019";
    } else if (rel.classification === "CONFIRMED_IN_MODEL") {
      stroke = isLight ? "#E11D48" : "#F43F5E";
      dasharray = undefined;
      animated = !isDimmed;
      pillText = isLight ? "#9F1239" : "#FDA4AF";
      pillBg = isLight ? "#FFF1F2" : "#1A0910";
    } else if (rel.classification === "POTENTIAL") {
      stroke = isLight ? "#D97706" : "#F59E0B";
      dasharray = "6 4";
      pillText = isLight ? "#92400E" : "#FCD34D";
      pillBg = isLight ? "#FFFBEB" : "#1B1206";
    } else {
      labelSuffix = " · INDET";
    }

    const baseLabel = rel.action
      ? rel.action
      : rel.port
        ? `${(rel.protocol ?? "tcp").toUpperCase()} ${rel.port}`
        : rel.relation_type;
    const chokeTag = !isSevered && edgeChoke >= 2 ? ` ×${edgeChoke}` : "";

    return {
      id: rel.id,
      source: rel.source_id,
      target: rel.target_id,
      type: "smoothstep",
      pathOptions: { borderRadius: 8 },
      animated,
      label: `${baseLabel}${labelSuffix}${chokeTag}`,
      style: {
        stroke,
        strokeWidth: isActiveStep ? 3.5 : rel.classification === "CONFIRMED_IN_MODEL" ? 2.5 : 2,
        strokeDasharray: dasharray,
        opacity: isDimmed ? 0.22 : 1,
      },
      labelStyle: {
        fill: pillText,
        fontSize: 10,
        fontWeight: isActiveStep ? 700 : 600,
        fontFamily: "JetBrains Mono, monospace",
      },
      labelBgStyle: {
        fill: pillBg,
        fillOpacity: isDimmed ? 0.35 : 0.96,
        stroke,
        strokeOpacity: 0.4,
        strokeWidth: 1,
      },
      labelBgPadding: [6, 3] as [number, number],
      labelBgBorderRadius: 4,
      data: { rel, isSevered },
    };
  });

  if (input.frozenPositions) {
    const frozenContainerDims: Record<string, { x: number; y: number; width: number; height: number }> = {};
    for (const [id, pos] of Object.entries(input.frozenPositions)) {
      if ((id.startsWith("vpc:") || id.startsWith("subnet:")) && pos.width && pos.height) {
        frozenContainerDims[id] = { x: pos.x, y: pos.y, width: pos.width, height: pos.height };
      }
    }
    return {
      nodes: buildFlowNodesFromPositions(
        input,
        input.frozenPositions,
        highlightedNodeIds,
        confirmedPathNodeIds,
        activePath !== null,
        cone.coneNodes,
        choke.nodePathCounts,
        frozenContainerDims,
      ),
      edges: flowEdges,
      computedPositions: input.frozenPositions,
    };
  }

  const vpcMap = new Map<string, ElkNode>();
  const subnetMap = new Map<string, ElkNode>();
  const topChildren: ElkNode[] = [];
  const layerGap = input.direction === "LR" ? "120" : "84";

  for (const cont of input.containers) {
    if (cont.kind === "vpc") {
      const vpcElk: ElkNode = {
        id: cont.id,
        layoutOptions: {
          "elk.padding": "[top=54,left=28,bottom=28,right=28]",
          "elk.algorithm": "layered",
          "elk.direction": input.direction === "LR" ? "RIGHT" : "DOWN",
          "elk.spacing.nodeNode": "48",
          "elk.layered.spacing.nodeNodeBetweenLayers": layerGap,
          "elk.layered.spacing.edgeNodeBetweenLayers": "36",
          "elk.spacing.edgeLabel": "16",
        },
        children: [],
      };
      vpcMap.set(cont.address, vpcElk);
      topChildren.push(vpcElk);
    }
  }

  for (const cont of input.containers) {
    if (cont.kind === "subnet") {
      const subElk: ElkNode = {
        id: cont.id,
        layoutOptions: {
          "elk.padding": "[top=48,left=24,bottom=24,right=24]",
          "elk.algorithm": "layered",
          "elk.direction": input.direction === "LR" ? "RIGHT" : "DOWN",
          "elk.spacing.nodeNode": "48",
          "elk.layered.spacing.nodeNodeBetweenLayers": layerGap,
          "elk.layered.spacing.edgeNodeBetweenLayers": "36",
          "elk.spacing.edgeLabel": "16",
        },
        children: [],
      };
      subnetMap.set(cont.address, subElk);
      const vpcAddr = cont.parent_id?.startsWith("vpc:") ? cont.parent_id.slice(4) : null;
      if (vpcAddr && vpcMap.has(vpcAddr)) {
        vpcMap.get(vpcAddr)!.children!.push(subElk);
      } else {
        topChildren.push(subElk);
      }
    }
  }

  for (const node of input.nodes) {
    const measured = input.measuredSizes[node.id];
    const elkChild: ElkNode = {
      id: node.id,
      width: measured?.width ?? DEFAULT_NODE_WIDTH,
      height: measured?.height ?? DEFAULT_NODE_HEIGHT,
    };

    if (node.subnet_id && subnetMap.has(node.subnet_id)) {
      subnetMap.get(node.subnet_id)!.children!.push(elkChild);
    } else if (node.vpc_id && vpcMap.has(node.vpc_id)) {
      vpcMap.get(node.vpc_id)!.children!.push(elkChild);
    } else {
      topChildren.push(elkChild);
    }
  }

  const nonEmptyTopChildren = topChildren.filter((child) => {
    if (child.id.startsWith("vpc:")) {
      const hasChildren = (child.children ?? []).some(
        (sub) => !sub.id.startsWith("subnet:") || (sub.children?.length ?? 0) > 0,
      );
      if (hasChildren && child.children) {
        child.children = child.children.filter(
          (sub) => !sub.id.startsWith("subnet:") || (sub.children?.length ?? 0) > 0,
        );
      }
      return hasChildren;
    }
    if (child.id.startsWith("subnet:")) {
      return (child.children?.length ?? 0) > 0;
    }
    return true;
  });

  const activeNodeIds = new Set(input.nodes.map((n) => n.id));
  const elkEdges = visibleEdges
    .filter((e) => activeNodeIds.has(e.source_id) && activeNodeIds.has(e.target_id))
    .map((e) => ({
      id: e.id,
      sources: [e.source_id],
      targets: [e.target_id],
    }));

  const rootGraph: ElkNode = {
    id: "root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": input.direction === "LR" ? "RIGHT" : "DOWN",
      "elk.hierarchyHandling": "INCLUDE_CHILDREN",
      "elk.spacing.nodeNode": "48",
      "elk.layered.spacing.nodeNodeBetweenLayers": layerGap,
      "elk.layered.spacing.edgeNodeBetweenLayers": "36",
      "elk.spacing.edgeLabel": "16",
      "elk.edgeRouting": "ORTHOGONAL",
    },
    children: nonEmptyTopChildren,
    edges: elkEdges,
  };

  const elk = await getElk();
  const laidOut = await elk.layout(rootGraph);
  const positions: Record<string, NodePosition> = {};
  const containerDims: Record<string, { x: number; y: number; width: number; height: number }> = {};

  function collectPositions(elkNode: ElkNode): void {
    if (elkNode.id !== "root") {
      const x = elkNode.x ?? 0;
      const y = elkNode.y ?? 0;
      if (elkNode.id.startsWith("vpc:") || elkNode.id.startsWith("subnet:")) {
        const width = Math.max(elkNode.width ?? 340, elkNode.id.startsWith("subnet:") ? 340 : 540);
        const height = elkNode.height ?? 210;
        positions[elkNode.id] = { x, y, width, height };
        containerDims[elkNode.id] = { x, y, width, height };
      } else {
        positions[elkNode.id] = { x, y };
      }
    }
    for (const ch of elkNode.children ?? []) {
      collectPositions(ch);
    }
  }
  collectPositions(laidOut);

  const flowNodes = buildFlowNodesFromPositions(
    input,
    positions,
    highlightedNodeIds,
    confirmedPathNodeIds,
    activePath !== null,
    cone.coneNodes,
    choke.nodePathCounts,
    containerDims,
  );

  return {
    nodes: flowNodes,
    edges: flowEdges,
    computedPositions: positions,
  };
}

function buildFlowNodesFromPositions(
  input: LayoutInput,
  positions: Record<string, NodePosition>,
  highlightedNodeIds: Set<string>,
  confirmedPathNodeIds: Set<string>,
  hasPathSelection: boolean,
  coneNodeIds: Set<string>,
  nodePathCounts: Map<string, number>,
  containerDims?: Record<string, { x: number; y: number; width: number; height: number }>,
): Node[] {
  const flowNodes: Node[] = [];
  const usedSubnets = new Set(input.nodes.map((n) => n.subnet_id).filter(Boolean));
  const usedVpcs = new Set(input.nodes.map((n) => n.vpc_id).filter(Boolean));

  for (const cont of input.containers) {
    if (cont.kind === "vpc" && usedVpcs.has(cont.address)) {
      const pos = positions[cont.id] ?? { x: 0, y: 0 };
      const dim = containerDims?.[cont.id];
      flowNodes.push({
        id: cont.id,
        type: "vpcFrame",
        position: pos,
        style: dim ? { width: dim.width, height: dim.height } : { width: 540, height: 340 },
        draggable: false,
        selectable: false,
        data: { container: cont },
        zIndex: -2,
      });
    }
  }

  for (const cont of input.containers) {
    if (cont.kind === "subnet" && usedSubnets.has(cont.address)) {
      const pos = positions[cont.id] ?? { x: 20, y: 40 };
      const dim = containerDims?.[cont.id];
      const hasVpcParent = cont.parent_id && usedVpcs.has(cont.parent_id.slice(4));
      flowNodes.push({
        id: cont.id,
        type: "subnetFrame",
        position: pos,
        parentId: hasVpcParent ? cont.parent_id! : undefined,
        extent: hasVpcParent ? "parent" : undefined,
        style: dim ? { width: dim.width, height: dim.height } : { width: 300, height: 190 },
        draggable: false,
        selectable: false,
        data: { container: cont },
        zIndex: -1,
      });
    }
  }

  const hasCone = coneNodeIds.size > 0;
  for (const n of input.nodes) {
    const pos = positions[n.id] ?? { x: 0, y: 0 };
    const parentId = n.subnet_id
      ? `subnet:${n.subnet_id}`
      : n.vpc_id
        ? `vpc:${n.vpc_id}`
        : undefined;
    const isDimmed =
      (hasPathSelection && !highlightedNodeIds.has(n.id)) ||
      (hasCone && !coneNodeIds.has(n.id));

    flowNodes.push({
      id: n.id,
      type: "blastNode",
      position: pos,
      parentId,
      extent: parentId ? "parent" : undefined,
      data: {
        node: n,
        isDimmed,
        isHighlighted:
          (hasPathSelection && highlightedNodeIds.has(n.id)) ||
          (hasCone && coneNodeIds.has(n.id)),
        isOnConfirmedPath: confirmedPathNodeIds.has(n.id),
        chokeCount: nodePathCounts.get(n.id) ?? 0,
      },
      zIndex: 2,
    });
  }

  return flowNodes;
}
