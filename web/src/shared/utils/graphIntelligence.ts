import type { AttackPathData, GraphEdgeData } from "../types/cloudTypes";

export interface BlastRadiusCone {
  upstreamNodes: Set<string>;
  downstreamNodes: Set<string>;
  coneNodes: Set<string>;
  coneEdges: Set<string>;
}

export function computeBlastRadiusCone(
  focusNodeId: string | null,
  edges: GraphEdgeData[],
): BlastRadiusCone {
  const upstreamNodes = new Set<string>();
  const downstreamNodes = new Set<string>();
  const coneNodes = new Set<string>();
  const coneEdges = new Set<string>();

  if (!focusNodeId) {
    return { upstreamNodes, downstreamNodes, coneNodes, coneEdges };
  }

  coneNodes.add(focusNodeId);

  const fwdQueue = [focusNodeId];
  while (fwdQueue.length > 0) {
    const cur = fwdQueue.shift()!;
    for (const e of edges) {
      if (e.source_id === cur) {
        coneEdges.add(e.id);
        if (!downstreamNodes.has(e.target_id)) {
          downstreamNodes.add(e.target_id);
          coneNodes.add(e.target_id);
          fwdQueue.push(e.target_id);
        }
      }
    }
  }

  const bwdQueue = [focusNodeId];
  while (bwdQueue.length > 0) {
    const cur = bwdQueue.shift()!;
    for (const e of edges) {
      if (e.target_id === cur) {
        coneEdges.add(e.id);
        if (!upstreamNodes.has(e.source_id)) {
          upstreamNodes.add(e.source_id);
          coneNodes.add(e.source_id);
          bwdQueue.push(e.source_id);
        }
      }
    }
  }

  return { upstreamNodes, downstreamNodes, coneNodes, coneEdges };
}

export interface ChokePointStats {
  nodePathCounts: Map<string, number>;
  edgePathCounts: Map<string, number>;
  maxEdgeCount: number;
  bottleneckEdgeIds: Set<string>;
}

export function computeChokePoints(paths: AttackPathData[]): ChokePointStats {
  const nodePathCounts = new Map<string, number>();
  const edgePathCounts = new Map<string, number>();

  for (const p of paths) {
    for (const nid of new Set(p.node_ids)) {
      nodePathCounts.set(nid, (nodePathCounts.get(nid) ?? 0) + 1);
    }
    for (const eid of new Set(p.edge_ids)) {
      edgePathCounts.set(eid, (edgePathCounts.get(eid) ?? 0) + 1);
    }
  }

  let maxEdgeCount = 0;
  for (const c of edgePathCounts.values()) {
    if (c > maxEdgeCount) maxEdgeCount = c;
  }

  const bottleneckEdgeIds = new Set<string>();
  const threshold = maxEdgeCount >= 2 ? 2 : maxEdgeCount;
  if (threshold > 0) {
    for (const [eid, c] of edgePathCounts.entries()) {
      if (c >= threshold) bottleneckEdgeIds.add(eid);
    }
  }

  return { nodePathCounts, edgePathCounts, maxEdgeCount, bottleneckEdgeIds };
}
