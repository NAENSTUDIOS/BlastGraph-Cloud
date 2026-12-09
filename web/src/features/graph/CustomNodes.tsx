import { Handle, Position, type NodeProps } from "@xyflow/react";
import {
  AlertTriangle,
  Database,
  Globe,
  HardDrive,
  HelpCircle,
  KeyRound,
  Lock,
  Server,
  Shield,
  ShieldAlert,
  UserCheck,
  Zap,
} from "lucide-react";
import type { GraphContainerData, GraphNodeData } from "../../shared/types/cloudTypes";

function NodeIcon({ nodeType }: { nodeType: string }) {
  switch (nodeType) {
    case "internet":
      return <Globe className="h-4 w-4 text-rose-600 dark:text-rose-400" />;
    case "compute":
      return <Server className="h-4 w-4 text-sky-600 dark:text-sky-400" />;
    case "lambda":
      return <Zap className="h-4 w-4 text-amber-600 dark:text-amber-400" />;
    case "database":
      return <Database className="h-4 w-4 text-rose-600 dark:text-rose-400" />;
    case "storage":
      return <HardDrive className="h-4 w-4 text-cyan-700 dark:text-cyan-400" />;
    case "secret":
    case "kms":
      return <KeyRound className="h-4 w-4 text-rose-600 dark:text-rose-400" />;
    case "identity":
      return <UserCheck className="h-4 w-4 text-indigo-600 dark:text-indigo-400" />;
    case "network_control":
      return <Shield className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />;
    default:
      return <ShieldAlert className="h-4 w-4 text-slate-600 dark:text-slate-400" />;
  }
}

function humanNodeTitle(node: GraphNodeData): string {
  switch (node.node_type) {
    case "internet":
      return "Public Internet Entry";
    case "compute":
      return node.is_entry ? "Public Compute Host" : "Compute Instance";
    case "database":
      return "Database Instance";
    case "storage":
      return "Object Storage Bucket";
    case "identity":
      return "IAM Principal / Role";
    case "lambda":
      return "Lambda Execution Function";
    case "secret":
    case "kms":
      return "Secrets / KMS Key";
    default:
      return node.resource_type.replace(/^aws_/, "").replaceAll("_", " ");
  }
}

export function BlastGraphNode({ data, selected }: NodeProps) {
  const payload = data as {
    node: GraphNodeData;
    isDimmed?: boolean;
    isHighlighted?: boolean;
    isOnConfirmedPath?: boolean;
    chokeCount?: number;
  };
  const node = payload.node;

  let leftAccentBar = "border-l-[3px] border-l-slate-500";
  if (node.unknown) {
    leftAccentBar = "border-l-[3px] border-l-sky-500 dark:border-l-sky-400";
  } else if (node.is_critical || node.is_entry || payload.isOnConfirmedPath) {
    leftAccentBar = "border-l-[3px] border-l-rose-600 dark:border-l-rose-500";
  }

  const borderClass = selected
    ? "border-cyan-500 ring-2 ring-cyan-500/35"
    : node.unknown
      ? "border-sky-400/50 border-dotted"
      : node.is_critical
        ? "border-rose-500/55"
        : payload.isHighlighted
          ? "border-amber-500/60"
          : "border-slate-300 dark:border-slate-700/80";

  return (
    <div
      className={`obsidian-card w-[240px] rounded-md border px-3 py-2.5 shadow-sm transition-opacity ${leftAccentBar} ${borderClass} ${
        payload.isOnConfirmedPath && !payload.isDimmed ? "node-confirmed-ring" : ""
      } ${payload.isDimmed ? "opacity-25" : "opacity-100"}`}
    >
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !bg-slate-500" />
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded border border-slate-200 bg-slate-50 dark:border-slate-700/80 dark:bg-slate-900">
            <NodeIcon nodeType={node.node_type} />
          </div>
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
              {humanNodeTitle(node)}
            </div>
            <div className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
              {node.resource_type}
            </div>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {node.unknown && (
            <span title="Contains after_unknown attributes">
              <HelpCircle className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
            </span>
          )}
          {node.sensitive && (
            <span title="Contains redacted sensitive fields">
              <Lock className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
            </span>
          )}
        </div>
      </div>

      <div className="mt-2 truncate rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-medium text-slate-900 dark:bg-slate-950/70 dark:text-slate-100">
        {node.resource_address || node.label}
      </div>

      {(node.is_entry || node.is_critical || node.unknown || (payload.chokeCount ?? 0) >= 2) && (
        <div className="mt-2 flex flex-wrap items-center gap-1">
          {node.is_entry && (
            <span className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[9px] font-bold text-amber-800 dark:text-amber-300">
              <AlertTriangle className="h-2.5 w-2.5" />
              ENTRYPOINT
            </span>
          )}
          {node.is_critical && (
            <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[9px] font-bold text-rose-800 dark:text-rose-300">
              CRITICAL ASSET
            </span>
          )}
          {(payload.chokeCount ?? 0) >= 2 && (
            <span className="rounded border border-amber-500/45 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[9px] font-bold text-amber-900 dark:text-amber-200">
              CHOKE ×{payload.chokeCount}
            </span>
          )}
          {node.unknown && (
            <span className="rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[9px] font-bold text-sky-800 dark:text-sky-300">
              UNKNOWN ATTRS
            </span>
          )}
        </div>
      )}
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !bg-cyan-500" />
    </div>
  );
}

export function VpcFrameNode({ data }: NodeProps) {
  const { container } = data as { container: GraphContainerData };
  return (
    <div className="h-full w-full rounded-lg border border-dashed border-sky-400/60 bg-[#F0F7FF]/75 p-2.5 dark:border-sky-400/30 dark:bg-sky-500/[0.035]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="rounded border border-sky-300 bg-white/90 px-2 py-0.5 font-mono text-[10px] font-semibold text-sky-900 dark:border-sky-400/30 dark:bg-slate-950/90 dark:text-sky-200">
          VPC · {container.label} {container.cidr ? `(${container.cidr})` : ""}
        </span>
        <span className="rounded border border-slate-300 bg-white/80 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-slate-600 dark:border-slate-700 dark:bg-slate-950/75 dark:text-slate-400">
          BOUNDARY FRAME — NOT REACHABILITY PROOF
        </span>
      </div>
    </div>
  );
}

export function SubnetFrameNode({ data }: NodeProps) {
  const { container } = data as { container: GraphContainerData };
  return (
    <div className="h-full w-full overflow-hidden rounded-md border border-dashed border-slate-300 bg-white/60 p-2 dark:border-slate-700/80 dark:bg-slate-900/35">
      <div
        title={`Subnet · ${container.label} ${container.cidr ? `(${container.cidr})` : ""}`}
        className="inline-block max-w-full truncate rounded border border-slate-300 bg-white/90 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-950/85 dark:text-slate-300"
      >
        Subnet · {container.label} {container.cidr ? `(${container.cidr})` : ""}
      </div>
    </div>
  );
}
