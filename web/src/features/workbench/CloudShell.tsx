import { useEffect, useState } from "react";
import {
  Activity,
  FileCheck2,
  FolderClock,
  GitBranch,
  KeyRound,
  LayoutDashboard,
  Menu,
  Moon,
  Network,
  Search,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Sun,
  UploadCloud,
  UserCheck,
  X,
} from "lucide-react";
import { useCloudStore, type CloudSection } from "../../app/store";
import { CommandPaletteModal } from "../../shared/components/CommandPaletteModal";
import { ToastHost } from "../../shared/components/ToastHost";
import { DashboardView } from "../dashboard/DashboardView";
import { EvidenceManifestView } from "../evidence/EvidenceManifestView";
import { FindingsExplorerView } from "../findings/FindingsExplorerView";
import { AttackGraphView } from "../graph/AttackGraphView";
import { IamGovernanceView } from "../iam/IamGovernanceView";
import { IntakeUploadView } from "../intake/IntakeUploadView";
import { JobsHistoryView } from "../jobs/JobsHistoryView";
import { RemediationSimulatorView } from "../remediation/RemediationSimulatorView";
import { AuthAndModeView } from "../settings/AuthAndModeView";
import { VpcNetworkView } from "../vpc/VpcNetworkView";
import { DetectionMatrixView } from "../detection/DetectionMatrixView";

const NAV_ITEMS: { id: CloudSection; label: string; icon: typeof LayoutDashboard }[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "intake", label: "Upload & Pipeline", icon: UploadCloud },
  { id: "jobs", label: "Job History", icon: FolderClock },
  { id: "graph", label: "Attack Graph", icon: GitBranch },
  { id: "findings", label: "Findings", icon: ShieldAlert },
  { id: "iam", label: "IAM Governance", icon: UserCheck },
  { id: "vpc", label: "VPC & Network", icon: Network },
  { id: "detection", label: "Detection Matrix", icon: Activity },
  { id: "remediation", label: "Remediation Sim", icon: SlidersHorizontal },
  { id: "evidence", label: "Evidence & Export", icon: FileCheck2 },
  { id: "settings", label: "Auth & Mode", icon: KeyRound },
];

export function CloudShell() {
  const backendMode = useCloudStore((s) => s.backendMode);
  const activeSection = useCloudStore((s) => s.activeSection);
  const setActiveSection = useCloudStore((s) => s.setActiveSection);
  const health = useCloudStore((s) => s.health);
  const operator = useCloudStore((s) => s.operator);
  const activeJob = useCloudStore((s) => s.activeJob);
  const busyAction = useCloudStore((s) => s.busyAction);
  const theme = useCloudStore((s) => s.theme);
  const toggleTheme = useCloudStore((s) => s.toggleTheme);

  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  useEffect(() => {
    function onGlobalKey(ev: KeyboardEvent): void {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        setPaletteOpen((p) => !p);
      }
    }
    window.addEventListener("keydown", onGlobalKey);
    return () => window.removeEventListener("keydown", onGlobalKey);
  }, []);

  useEffect(() => {
    if (!mobileNavOpen) return;
    function onKeyDown(ev: KeyboardEvent): void {
      if (ev.key === "Escape") {
        setMobileNavOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [mobileNavOpen]);

  function navigateTo(section: CloudSection): void {
    setActiveSection(section);
    setMobileNavOpen(false);
  }

  function renderMainSection() {
    switch (activeSection) {
      case "dashboard":
        return <DashboardView />;
      case "intake":
        return <IntakeUploadView />;
      case "jobs":
        return <JobsHistoryView />;
      case "graph":
        return <AttackGraphView />;
      case "findings":
        return <FindingsExplorerView />;
      case "iam":
        return <IamGovernanceView />;
      case "vpc":
        return <VpcNetworkView />;
      case "detection":
        return <DetectionMatrixView />;
      case "remediation":
        return <RemediationSimulatorView />;
      case "evidence":
        return <EvidenceManifestView />;
      case "settings":
        return <AuthAndModeView />;
    }
  }

  return (
    <div className="obsidian-canvas-grid flex min-h-screen flex-col text-[var(--text-primary)]">
      {/* Top 48px Obsidian Header */}
      <header className="obsidian-panel sticky top-0 z-30 border-b backdrop-blur">
        <div className="flex h-12 items-center justify-between gap-2 px-3 sm:px-5">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md border border-slate-300 p-1.5 text-slate-800 lg:hidden dark:border-slate-700 dark:text-slate-100"
            >
              <Menu className="h-4 w-4" />
            </button>

            <Shield className="h-5 w-5 shrink-0 text-cyan-700 dark:text-cyan-400" />
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="truncate whitespace-nowrap text-sm font-bold tracking-tight text-slate-900 dark:text-slate-100">
                  BlastGraph Cloud
                </span>
                <span className="hidden whitespace-nowrap text-[10px] font-medium text-slate-500 xl:inline dark:text-slate-400">
                  by NAENSTUDIOS
                </span>
                <span className="hidden whitespace-nowrap rounded border border-emerald-600/35 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-800 sm:inline dark:text-emerald-300">
                  {health?.mode ?? "OFFLINE"}
                </span>
              </div>
              {activeJob && (
                <div className="hidden truncate font-mono text-[10px] text-slate-600 sm:block dark:text-slate-400">
                  Active Job: {activeJob.filename} ({activeJob.upload_id.slice(0, 8)})
                </div>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette (Ctrl+K)"
              className="hidden items-center gap-1.5 rounded-md border border-slate-300 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 sm:flex dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Search className="h-3.5 w-3.5" />
              <span>Search</span>
              <kbd className="rounded bg-slate-200 px-1 font-mono text-[10px] dark:bg-slate-800">
                Ctrl+K
              </kbd>
            </button>

            {busyAction && (
              <span className="inline-flex items-center gap-1 rounded bg-cyan-500/15 px-2 py-1 font-mono text-[11px] font-medium text-cyan-800 dark:text-cyan-300">
                <Activity className="h-3 w-3 animate-pulse" />
                <span className="hidden sm:inline">{busyAction}</span>
              </span>
            )}

            <button
              type="button"
              onClick={() => navigateTo("settings")}
              title={operator ? `${operator.operator_id} (${operator.role})` : "Local Operator"}
              className="max-w-[125px] truncate whitespace-nowrap rounded-md border border-slate-300 px-2 py-1 font-mono text-[11px] font-medium text-slate-800 hover:bg-slate-100 sm:max-w-none sm:px-2.5 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {operator ? (
                <>
                  <span>{operator.operator_id}</span>
                  <span className="hidden sm:inline"> ({operator.role})</span>
                </>
              ) : (
                "Local"
              )}
            </button>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              className="rounded-md border border-slate-300 p-1.5 text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {theme === "dark" ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </div>
      </header>

      <ToastHost />

      <div className="flex flex-1">
        {/* Desktop Sidebar */}
        <aside className="obsidian-panel hidden w-56 shrink-0 flex-col justify-between border-r p-3 lg:flex">
          <nav aria-label="Cloud workbench sections" className="space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => navigateTo(item.id)}
                  aria-current={active ? "page" : undefined}
                  className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-xs font-medium ${
                    active
                      ? "bg-cyan-700 text-white"
                      : "text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>

          <div className="mt-4 rounded-md border border-slate-200 bg-slate-50 p-2.5 text-[10px] dark:border-slate-800 dark:bg-[#070B14]">
            <div className="font-bold tracking-wider text-slate-600 uppercase dark:text-slate-400">
              System Health
            </div>
            <div className="mt-1.5 space-y-1 font-mono text-slate-700 dark:text-slate-300">
              <div className="flex justify-between">
                <span>Core</span>
                <span>v{health?.core_version ?? "1.0.0"}</span>
              </div>
              <div className="flex justify-between">
                <span>{backendMode === "browser-native" ? "IndexedDB" : "SQLite"}</span>
                <span className="text-emerald-700 dark:text-emerald-400">
                  {backendMode === "browser-native" ? "READY" : "WAL OK"}
                </span>
              </div>
              <div className="flex justify-between">
                <span>AWS SDK</span>
                <span>{health?.aws_connected ? "ENABLED" : "BLOCKED"}</span>
              </div>
            </div>
          </div>
        </aside>

        {/* Mobile Drawer */}
        {mobileNavOpen && (
          <div className="fixed inset-0 z-40 flex lg:hidden">
            <div
              className="fixed inset-0 bg-slate-950/70"
              onClick={() => setMobileNavOpen(false)}
              aria-hidden="true"
            />
            <div
              role="dialog"
              aria-label="Mobile navigation"
              className="relative z-50 flex w-64 max-w-[80vw] flex-col border-r border-slate-300 bg-white p-4 dark:border-slate-800 dark:bg-slate-900"
            >
              <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
                <span className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  BlastGraph Cloud
                </span>
                <button
                  type="button"
                  onClick={() => setMobileNavOpen(false)}
                  aria-label="Close navigation menu"
                  className="rounded p-1 text-slate-700 dark:text-slate-200"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <nav className="mt-3 space-y-1">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  const active = activeSection === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => navigateTo(item.id)}
                      aria-current={active ? "page" : undefined}
                      className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-xs font-medium ${
                        active
                          ? "bg-cyan-700 text-white"
                          : "text-slate-800 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </nav>
            </div>
          </div>
        )}

        {/* Main Content */}
        <main className="min-w-0 flex-1 p-4 sm:p-6">{renderMainSection()}</main>
      </div>

      <CommandPaletteModal open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </div>
  );
}
