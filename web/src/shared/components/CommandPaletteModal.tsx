import { useEffect, useMemo, useState } from "react";
import { Command, CornerDownLeft, GitBranch, Search, ShieldAlert, ShieldCheck, Sliders, SunMoon, X } from "lucide-react";
import { useCloudStore } from "../../app/store";

interface PaletteItem {
  id: string;
  category: "Action" | "Section" | "Attack Path" | "Node" | "Finding" | "Control" | "Job";
  title: string;
  subtitle: string;
  run: () => void;
}

export function CommandPaletteModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const activeBundle = useCloudStore((s) => s.activeBundle);
  const jobs = useCloudStore((s) => s.jobs);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const selectPath = useCloudStore((s) => s.selectPath);
  const selectNode = useCloudStore((s) => s.selectNode);
  const selectFinding = useCloudStore((s) => s.selectFinding);
  const openJob = useCloudStore((s) => s.openJob);
  const toggleTheme = useCloudStore((s) => s.toggleTheme);
  const runSimulation = useCloudStore((s) => s.runSimulation);
  const exportActiveArtifact = useCloudStore((s) => s.exportActiveArtifact);

  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);

  useEffect(() => {
    if (open) {
      setQuery("");
      setCursor(0);
    }
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const list: PaletteItem[] = [
      {
        id: "act-theme",
        category: "Action",
        title: "Toggle Theme (Obsidian Dark / Daylight Light)",
        subtitle: "Switch contrast surface theme",
        run: () => toggleTheme(),
      },
      {
        id: "sec-dash",
        category: "Section",
        title: "Security Intelligence Dashboard",
        subtitle: "Posture constellation, trend bars & local quota",
        run: () => setActiveSection("dashboard"),
      },
      {
        id: "sec-intake",
        category: "Section",
        title: "Upload & Live Pipeline",
        subtitle: "Preflight & analyze Terraform plan JSON",
        run: () => setActiveSection("intake"),
      },
      {
        id: "sec-jobs",
        category: "Section",
        title: "Job Queue & Persisted History",
        subtitle: "Persisted job history & retention cleanup",
        run: () => setActiveSection("jobs"),
      },
      {
        id: "sec-graph",
        category: "Section",
        title: "Interactive Attack Graph",
        subtitle: "Blast-radius lens, choke points & hop scrubber",
        run: () => setActiveSection("graph"),
      },
      {
        id: "sec-rem",
        category: "Section",
        title: "Remediation Cut-Set Simulator",
        subtitle: "Split topology diff sandbox & HCL patches",
        run: () => setActiveSection("remediation"),
      },
      {
        id: "sec-find",
        category: "Section",
        title: "Findings Explorer",
        subtitle: "Search severity, classification & JSON Pointers",
        run: () => setActiveSection("findings"),
      },
      {
        id: "sec-iam",
        category: "Section",
        title: "IAM Governance",
        subtitle: "Principals, boundaries & Engine 2 status",
        run: () => setActiveSection("iam"),
      },
      {
        id: "sec-vpc",
        category: "Section",
        title: "VPC & Network Security",
        subtitle: "Subnets, security groups & NACLs",
        run: () => setActiveSection("vpc"),
      },
      {
        id: "sec-det",
        category: "Section",
        title: "Detection Telemetry Coverage Matrix",
        subtitle: "Engine 6 CloudTrail, VPC Flow Log & rule coverage",
        run: () => setActiveSection("detection"),
      },
      {
        id: "sec-ev",
        category: "Section",
        title: "Evidence, Manifest & Export",
        subtitle: "RFC 8785 digests, audit log & HTML/JSON downloads",
        run: () => setActiveSection("evidence"),
      },
      {
        id: "sec-settings",
        category: "Section",
        title: "Workspace Privacy, Session & Mode Settings",
        subtitle: "Theme, IndexedDB backup & OFFLINE vs AWS_CONNECTED mode",
        run: () => setActiveSection("settings"),
      },
    ];

    if (activeBundle) {
      if ((activeBundle.report.remediation?.candidates?.length ?? 0) > 0) {
        list.unshift({
          id: "act-sim-opt",
          category: "Action",
          title: `Simulate Optimal Fix (Cost ${activeBundle.report.remediation.total_cost})`,
          subtitle: "Run Engine 5 minimum-cost hitting-set cut simulation",
          run: () => {
            void runSimulation(activeBundle.report.remediation.selected_control_ids ?? []);
            setActiveSection("remediation");
          },
        });
      }
      list.push({
        id: "act-exp-html",
        category: "Action",
        title: "Export Standalone HTML Security Report",
        subtitle: "Download sanitized self-contained report.html",
        run: () => void exportActiveArtifact("html"),
      });

      for (const p of activeBundle.report.graph.paths) {
        list.push({
          id: `path-${p.path_id}`,
          category: "Attack Path",
          title: `${p.path_id} (${p.classification})`,
          subtitle: p.summary,
          run: () => {
            selectPath(p.path_id);
            setActiveSection("graph");
          },
        });
      }

      for (const n of activeBundle.report.graph.nodes) {
        list.push({
          id: `node-${n.id}`,
          category: "Node",
          title: n.resource_address || n.label,
          subtitle: `${n.resource_type}${n.is_critical ? " · CRITICAL" : ""}`,
          run: () => {
            selectNode(n.id);
            setActiveSection("graph");
          },
        });
      }

      for (const f of activeBundle.report.findings) {
        list.push({
          id: `find-${f.finding_id}`,
          category: "Finding",
          title: `${f.rule_id} · ${f.title}`,
          subtitle: `${f.severity} · ${f.provenance.resource_address}`,
          run: () => {
            selectFinding(f.finding_id);
            setActiveSection("findings");
          },
        });
      }

      for (const c of activeBundle.report.remediation?.candidates ?? []) {
        list.push({
          id: `ctrl-${c.control_id}`,
          category: "Control",
          title: `${c.control_id} · ${c.title}`,
          subtitle: `${c.target_resource} · Breaks ${c.covered_path_ids.length} path(s) · Cost ${c.cost_weight}`,
          run: () => setActiveSection("remediation"),
        });
      }
    }

    for (const j of jobs.slice(0, 20)) {
      list.push({
        id: `job-${j.upload_id}`,
        category: "Job",
        title: j.filename,
        subtitle: `${j.state} · ${j.summary?.total_findings ?? 0} findings · ${j.upload_id.slice(0, 8)}…`,
        run: () => void openJob(j),
      });
    }

    const q = query.trim().toLowerCase();
    return q
      ? list.filter(
          (item) =>
            item.title.toLowerCase().includes(q) ||
            item.subtitle.toLowerCase().includes(q) ||
            item.category.toLowerCase().includes(q),
        )
      : list.slice(0, 14);
  }, [
    activeBundle,
    jobs,
    query,
    toggleTheme,
    setActiveSection,
    selectPath,
    selectNode,
    selectFinding,
    openJob,
    runSimulation,
    exportActiveArtifact,
  ]);

  useEffect(() => {
    if (!open) return;
    function onKeyDown(ev: KeyboardEvent) {
      if (ev.key === "Escape") {
        ev.preventDefault();
        onClose();
      } else if (ev.key === "ArrowDown") {
        ev.preventDefault();
        setCursor((c) => (items.length ? (c + 1) % items.length : 0));
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        setCursor((c) => (items.length ? (c - 1 + items.length) % items.length : 0));
      } else if (ev.key === "Enter" && items[cursor]) {
        ev.preventDefault();
        items[cursor].run();
        onClose();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, items, cursor, onClose]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/70 px-4 pt-16 backdrop-blur-sm">
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette search"
        className="obsidian-panel w-full max-w-xl overflow-hidden rounded-xl border shadow-2xl"
      >
        <div className="flex items-center gap-2 border-b border-slate-200 px-3.5 py-2.5 dark:border-slate-800">
          <Search className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
          <input
            type="text"
            autoFocus
            aria-label="Search nodes, attack paths, findings, or commands"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setCursor(0);
            }}
            placeholder="Jump to node, path, finding, control, job, or command..."
            className="w-full bg-transparent text-xs text-slate-900 placeholder:text-slate-500 focus:outline-none dark:text-slate-100"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="rounded p-1 text-slate-500 hover:bg-slate-200 dark:hover:bg-slate-800"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>

        <ul className="max-h-80 divide-y divide-slate-200/70 overflow-y-auto dark:divide-slate-800/70">
          {items.length === 0 ? (
            <li className="px-4 py-6 text-center text-xs text-slate-500 dark:text-slate-400">
              No matching commands, resources, or paths.
            </li>
          ) : (
            items.map((item, idx) => (
              <li key={item.id}>
                <button
                  type="button"
                  onMouseEnter={() => setCursor(idx)}
                  onClick={() => {
                    item.run();
                    onClose();
                  }}
                  className={`flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left text-xs ${
                    idx === cursor
                      ? "bg-cyan-700 text-white"
                      : "hover:bg-slate-100 dark:hover:bg-slate-800/60"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    {item.category === "Attack Path" ? (
                      <GitBranch className="h-3.5 w-3.5 shrink-0" />
                    ) : item.category === "Finding" ? (
                      <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                    ) : item.category === "Action" ? (
                      item.id === "act-theme" ? (
                        <SunMoon className="h-3.5 w-3.5 shrink-0" />
                      ) : (
                        <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                      )
                    ) : item.category === "Section" ? (
                      <Sliders className="h-3.5 w-3.5 shrink-0" />
                    ) : (
                      <Command className="h-3.5 w-3.5 shrink-0" />
                    )}
                    <div className="min-w-0">
                      <div className="truncate font-medium">{item.title}</div>
                      <div
                        className={`truncate font-mono text-[10px] ${
                          idx === cursor ? "text-cyan-100" : "text-slate-500 dark:text-slate-400"
                        }`}
                      >
                        {item.subtitle}
                      </div>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2 font-mono text-[10px]">
                    <span
                      className={`rounded px-1.5 py-0.5 ${
                        idx === cursor
                          ? "bg-white/20 text-white"
                          : "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                      }`}
                    >
                      {item.category}
                    </span>
                    {idx === cursor && <CornerDownLeft className="h-3 w-3" />}
                  </div>
                </button>
              </li>
            ))
          )}
        </ul>
      </div>
    </div>
  );
}
