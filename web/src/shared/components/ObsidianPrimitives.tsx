import { useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  HelpCircle,
  MinusCircle,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type {
  AnalysisBundle,
  Classification,
  Confidence,
  EngineExecutionStatus,
  Severity,
} from "../types/cloudTypes";

export function SeverityPill({ severity }: { severity: Severity }) {
  const map: Record<Severity, string> = {
    CRITICAL: "border-rose-600/40 bg-rose-500/15 text-rose-800 dark:border-rose-500/40 dark:text-rose-300",
    HIGH: "border-orange-600/40 bg-orange-500/15 text-orange-800 dark:border-orange-500/40 dark:text-orange-300",
    MEDIUM: "border-amber-600/40 bg-amber-500/15 text-amber-800 dark:border-amber-500/40 dark:text-amber-300",
    LOW: "border-sky-600/40 bg-sky-500/15 text-sky-800 dark:border-sky-500/40 dark:text-sky-300",
    INFO: "border-slate-500/40 bg-slate-500/15 text-slate-700 dark:text-slate-300",
  };
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] font-bold ${map[severity]}`}>
      {severity === "CRITICAL" || severity === "HIGH" ? (
        <ShieldAlert className="h-3 w-3 shrink-0" />
      ) : (
        <AlertTriangle className="h-3 w-3 shrink-0" />
      )}
      <span>SEV: {severity}</span>
    </span>
  );
}

export function ConfidencePill({ confidence }: { confidence: Confidence }) {
  return (
    <span className="inline-flex items-center gap-1 rounded border border-indigo-600/40 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-800 dark:border-indigo-400/40 dark:text-indigo-300">
      <Sparkles className="h-3 w-3 shrink-0" />
      <span>CONF: {confidence}</span>
    </span>
  );
}

export function ClassificationPill({ classification }: { classification: Classification }) {
  if (classification === "CONFIRMED_IN_MODEL") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-rose-600/45 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-rose-800 dark:border-rose-500/45 dark:text-rose-300">
        <ShieldAlert className="h-3 w-3 shrink-0" />
        <span>CONFIRMED_IN_MODEL</span>
      </span>
    );
  }
  if (classification === "POTENTIAL") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-amber-600/45 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-amber-800 dark:border-amber-500/45 dark:text-amber-300">
        <AlertTriangle className="h-3 w-3 shrink-0" />
        <span>POTENTIAL</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-sky-600/45 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-sky-800 dark:border-sky-400/40 dark:text-sky-300">
      <HelpCircle className="h-3 w-3 shrink-0" />
      <span>INDETERMINATE</span>
    </span>
  );
}

export function EngineStatusBadge({ status }: { status: EngineExecutionStatus }) {
  if (status === "EVALUATED") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-emerald-600/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-800 dark:text-emerald-300">
        <ShieldCheck className="h-3 w-3 shrink-0" />
        EVALUATED
      </span>
    );
  }
  if (status === "FAILED") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-rose-600/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-rose-800 dark:text-rose-300">
        <ShieldAlert className="h-3 w-3 shrink-0" />
        FAILED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-slate-400/50 bg-slate-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-700 dark:border-slate-600 dark:text-slate-300">
      <MinusCircle className="h-3 w-3 shrink-0" />
      {status}
    </span>
  );
}

export function ForensicCodeBlock({
  label,
  value,
  onCopied,
}: {
  label?: string;
  value: string;
  onCopied?: (text: string) => void;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      onCopied?.(value);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      onCopied?.("");
    }
  }

  return (
    <div className="obsidian-code rounded-md p-2.5">
      {label && (
        <div className="mb-1.5 flex items-center justify-between gap-2">
          <span className="text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
            {label}
          </span>
          <button
            type="button"
            onClick={() => void handleCopy()}
            aria-label={`Copy ${label}`}
            className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] font-medium text-slate-200 hover:bg-slate-800"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" />
                <span>Copied!</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                <span>Copy</span>
              </>
            )}
          </button>
        </div>
      )}
      <code className="block break-all font-mono text-[11px] leading-relaxed text-cyan-300">
        {value}
      </code>
    </div>
  );
}

export function ExecutiveVerdictBanner({
  bundle,
  viewMode,
  canSimulate,
  onSimulateOptimal,
  onSwitchCurrent,
  onSelectPath,
}: {
  bundle: AnalysisBundle;
  viewMode: "current" | "simulated";
  canSimulate: boolean;
  onSimulateOptimal: () => void;
  onSwitchCurrent?: () => void;
  onSelectPath?: (pathId: string) => void;
}) {
  const [collapsed, setCollapsed] = useState(false);

  const graph = bundle.report.graph;
  const rem = bundle.report.remediation;
  const paths =
    viewMode === "simulated" && rem?.simulated_graph
      ? rem.simulated_graph.paths
      : graph.paths;

  const confirmedPaths = paths.filter((p) => p.classification === "CONFIRMED_IN_MODEL");
  const potentialPaths = paths.filter((p) => p.classification === "POTENTIAL");
  const indetPaths = paths.filter((p) => p.classification === "INDETERMINATE");

  const confirmedCount = confirmedPaths.length;
  const indetCount = indetPaths.length;
  const topConfirmed = confirmedPaths[0] ?? potentialPaths[0] ?? null;
  const hasCandidates = (rem?.candidates?.length ?? 0) > 0;

  let toneClasses =
    "border-emerald-600/35 bg-emerald-500/10 text-emerald-950 dark:border-emerald-500/35 dark:bg-emerald-950/25 dark:text-emerald-100";
  let Icon = ShieldCheck;
  let headline = "No Confirmed Attack Paths Detected in Modeled Scope";
  let detail =
    indetCount > 0
      ? `${indetCount} indeterminate path(s) remain due to unresolved Terraform after_unknown attributes.`
      : "Zero confirmed or indeterminate reachability paths trace to modeled critical targets.";

  if (confirmedCount > 0) {
    toneClasses =
      "border-rose-600/40 bg-rose-500/10 text-rose-950 dark:border-rose-500/40 dark:bg-rose-950/30 dark:text-rose-100";
    Icon = ShieldAlert;
    const hopCount = topConfirmed?.edge_ids.length ?? 0;
    headline = `${confirmedCount} Confirmed Attack Path${confirmedCount > 1 ? "s" : ""} Reach Critical Target${confirmedCount > 1 ? "s" : ""}`;
    detail = topConfirmed
      ? `${hopCount}-hop modeled chain from ${topConfirmed.entry_node_id} to ${topConfirmed.target_node_id}${potentialPaths.length ? ` (+${potentialPaths.length} potential)` : ""}.`
      : `${confirmedCount} confirmed attack chain(s) present.`;
  } else if (indetCount > 0) {
    toneClasses =
      "border-sky-600/40 bg-sky-500/10 text-sky-950 dark:border-sky-500/40 dark:bg-sky-950/25 dark:text-sky-100";
    Icon = HelpCircle;
    headline = `0 Confirmed Paths · ${indetCount} Indeterminate Path${indetCount > 1 ? "s" : ""} Require Review`;
    detail =
      viewMode === "simulated" && rem.residual_indeterminate_paths?.length
        ? "Targeted confirmed/potential paths are blocked, while after_unknown edges remain unresolved until apply."
        : "Unresolved after_unknown Terraform attributes prevented confirming or ruling out reachability.";
  }

  return (
    <section
      aria-label="Executive Security Verdict"
      className={`rounded-lg border px-4 py-2.5 text-xs ${toneClasses}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <Icon className="h-4 w-4 shrink-0" />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold tracking-tight">{headline}</span>
              {topConfirmed && onSelectPath && !collapsed && (
                <button
                  type="button"
                  onClick={() => onSelectPath(topConfirmed.path_id)}
                  className="rounded border border-current/25 px-1.5 py-0.5 font-mono text-[10px] font-semibold hover:bg-black/5 dark:hover:bg-white/10"
                >
                  Focus {topConfirmed.path_id}
                </button>
              )}
            </div>
            {!collapsed && <p className="mt-0.5 text-[11px] opacity-90">{detail}</p>}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="tabular-nums rounded border border-rose-600/35 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] font-bold text-rose-800 dark:text-rose-200">
            {confirmedCount} Confirmed
          </span>
          <span className="tabular-nums rounded border border-sky-600/35 bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-800 dark:text-sky-200">
            {indetCount} Indeterminate
          </span>

          {viewMode === "current" && hasCandidates && canSimulate && (
            <button
              type="button"
              onClick={onSimulateOptimal}
              className="tabular-nums inline-flex items-center gap-1.5 rounded bg-emerald-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-600 dark:bg-emerald-600 dark:hover:bg-emerald-500"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>Simulate Optimal Fix · Cost {rem.total_cost}</span>
            </button>
          )}
          {viewMode === "simulated" && onSwitchCurrent && (
            <button
              type="button"
              onClick={onSwitchCurrent}
              className="rounded border border-current/30 px-2.5 py-1 text-[11px] font-semibold hover:bg-black/5 dark:hover:bg-white/10"
            >
              Return to Baseline
            </button>
          )}

          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            aria-expanded={!collapsed}
            className="rounded px-1.5 py-0.5 text-[11px] opacity-75 hover:opacity-100"
          >
            {collapsed ? "Expand" : "Compact"}
          </button>
        </div>
      </div>
    </section>
  );
}
