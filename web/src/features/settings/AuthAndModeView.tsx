import { useState, type FormEvent } from "react";
import { CloudOff, Database, KeyRound, LogOut, Moon, ShieldAlert, ShieldCheck, Sun, Terminal } from "lucide-react";
import { cloudRuntime } from "../../services/runtimeBackend";
import { useCloudStore } from "../../app/store";

export function AuthAndModeView() {
  const backendMode = useCloudStore((s) => s.backendMode);
  const health = useCloudStore((s) => s.health);
  const requireAuth = useCloudStore((s) => s.requireAuth);
  const operator = useCloudStore((s) => s.operator);
  const theme = useCloudStore((s) => s.theme);
  const toggleTheme = useCloudStore((s) => s.toggleTheme);
  const signIn = useCloudStore((s) => s.signIn);
  const signOut = useCloudStore((s) => s.signOut);
  const exportBackupBundle = useCloudStore((s) => s.exportBackupBundle);
  const clearLocalWorkspace = useCloudStore((s) => s.clearLocalWorkspace);
  const pushToast = useCloudStore((s) => s.pushToast);

  const [operatorId, setOperatorId] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);

  const initialCfg = cloudRuntime.getConfigService().getConfig();
  const [workspaceLabel, setWorkspaceLabel] = useState(initialCfg.workspaceLabel);

  async function onSubmit(ev: FormEvent): Promise<void> {
    ev.preventDefault();
    if (!operatorId.trim() || !password) return;
    setBusy(true);
    const ok = await signIn(operatorId.trim(), password);
    if (ok) {
      setPassword("");
    }
    setBusy(false);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Workspace Privacy, Session &amp; Operating Mode Settings
        </h1>
        <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
          Manage local workspace state, UI theme, and inspect explicit OFFLINE vs AWS_CONNECTED mode guarantees.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Honest Privacy & Session Panel */}
        <div className="rounded-lg border border-slate-300 bg-white p-5 dark:border-slate-700 dark:bg-slate-900">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            <KeyRound className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
            <h2>
              {backendMode === "browser-native"
                ? "Browser-Native Local Workspace (Static Origin)"
                : `Local PBKDF2 Session (${requireAuth ? "RBAC Enforced" : "Optional Mode"})`}
            </h2>
          </div>

          {backendMode === "browser-native" ? (
            <div className="mt-4 space-y-4 text-xs">
              <div className="rounded-md border border-amber-500/50 bg-amber-50 p-3 text-amber-950 dark:bg-amber-950/35 dark:text-amber-200">
                <div className="flex items-center gap-1.5 font-semibold">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  <span>Static Hosting Trust &amp; Privacy Disclosure</span>
                </div>
                <p className="mt-1">
                  Because this GitHub Pages PWA runs strictly inside your browser without a private backend server, client-side passwords or roles cannot enforce access control against someone with physical access to this browser profile. All plans, findings, and audit logs live strictly in origin-scoped{" "}
                  <code className="font-mono">IndexedDB</code> on your machine and never leave the device.
                </p>
              </div>

              <div>
                <label
                  htmlFor="workspace-label-input"
                  className="block font-semibold text-slate-800 dark:text-slate-200"
                >
                  Local Workspace Name
                </label>
                <div className="mt-1 flex gap-2">
                  <input
                    id="workspace-label-input"
                    type="text"
                    value={workspaceLabel}
                    onChange={(e) => setWorkspaceLabel(e.target.value)}
                    className="flex-1 rounded-md border border-slate-300 bg-slate-50 px-3 py-1.5 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      const nextLabel = workspaceLabel.trim() || "Local Browser Workspace";
                      cloudRuntime.getConfigService().updateConfig({ workspaceLabel: nextLabel });
                      setWorkspaceLabel(nextLabel);
                      pushToast({
                        tone: "success",
                        title: "Saved workspace label",
                        detail: nextLabel,
                      });
                    }}
                    className="rounded-md bg-cyan-700 px-3 py-1.5 font-semibold text-white hover:bg-cyan-600"
                  >
                    Save
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => void exportBackupBundle()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 px-3 py-1.5 font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
                >
                  <Database className="h-3.5 w-3.5" />
                  Export Local Workspace JSON
                </button>
                <button
                  type="button"
                  onClick={() => void clearLocalWorkspace()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 px-3 py-1.5 font-medium text-rose-800 hover:bg-rose-50 dark:text-rose-300 dark:hover:bg-rose-950/40"
                >
                  Clear Browser Storage
                </button>
              </div>
            </div>
          ) : operator ? (
            <div className="mt-4 space-y-3 text-xs">
              <div className="rounded-md border border-emerald-500/40 bg-emerald-50 p-3 text-emerald-950 dark:bg-emerald-950/30 dark:text-emerald-200">
                <div className="font-semibold">Signed In Operator</div>
                <div className="mt-1 font-mono">
                  ID: {operator.operator_id} · Role: {operator.role} · Mode: {operator.mode}
                </div>
              </div>
              <button
                type="button"
                onClick={() => void signOut()}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 px-3 py-1.5 font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign Out
              </button>
            </div>
          ) : (
            <form onSubmit={(e) => void onSubmit(e)} className="mt-4 space-y-3 text-xs">
              <p className="text-slate-600 dark:text-slate-300">
                Provision operators via CLI:{" "}
                <code className="font-mono">blastgraph-cloud create-operator analyst --role ANALYST --password-env PW</code>.
              </p>
              <div>
                <label
                  htmlFor="login-operator-id"
                  className="block font-semibold text-slate-800 dark:text-slate-200"
                >
                  Operator ID
                </label>
                <input
                  id="login-operator-id"
                  type="text"
                  value={operatorId}
                  onChange={(e) => setOperatorId(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-slate-50 px-3 py-1.5 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                  placeholder="e.g. analyst1"
                />
              </div>
              <div>
                <label
                  htmlFor="login-operator-password"
                  className="block font-semibold text-slate-800 dark:text-slate-200"
                >
                  Password
                </label>
                <input
                  id="login-operator-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-300 bg-slate-50 px-3 py-1.5 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={busy || !operatorId.trim() || !password}
                className="inline-flex items-center gap-1.5 rounded-md bg-cyan-700 px-4 py-1.5 font-semibold text-white hover:bg-cyan-600 disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {busy ? "Verifying..." : "Sign In"}
              </button>
            </form>
          )}

          {/* RBAC Matrix */}
          <div className="mt-5 border-t border-slate-200 pt-4 text-[11px] dark:border-slate-800">
            <div className="font-semibold text-slate-800 dark:text-slate-200">
              {backendMode === "browser-native"
                ? "Optional Loopback Server RBAC Roles (When Using Start-BlastGraph.ps1)"
                : "Local RBAC Role Permissions"}
            </div>
            <ul className="mt-2 space-y-1 font-mono text-slate-600 dark:text-slate-300">
              <li>ADMIN: analyze, view, export, simulate, cleanup, manage_users, audit</li>
              <li>ANALYST: analyze, view, export, simulate, audit</li>
              <li>AUDITOR: view, export, audit (read-only compliance profile)</li>
            </ul>
          </div>
        </div>

        {/* Appearance & Mode 2 AWS Connected Truth Panel */}
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-300 bg-white p-5 dark:border-slate-700 dark:bg-slate-900">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Workbench Appearance
            </h2>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
              Switch between WCAG AA high-contrast Light and Dark Nexus Aurora / Obsidian themes by
              NAENSTUDIOS.
            </p>
            <button
              type="button"
              onClick={toggleTheme}
              className="mt-3 inline-flex items-center gap-2 rounded-md border border-slate-300 bg-slate-50 px-3.5 py-2 text-xs font-medium text-slate-900 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              {theme === "dark" ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4" />}
              Active Theme: {theme.toUpperCase()} (Toggle)
            </button>
          </div>

          <div className="rounded-lg border border-slate-300 bg-white p-5 dark:border-slate-700 dark:bg-slate-900">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <CloudOff className="h-4 w-4 text-slate-600 dark:text-slate-300" />
              <h2>Mode 2 — AWS Connected Architecture</h2>
            </div>
            <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-300">
              Current state: <code className="font-mono font-semibold">{health?.mode ?? "OFFLINE"}</code> (
              <code className="font-mono">aws_connected: {String(health?.aws_connected ?? false)}</code>).
              Zero AWS credentials or endpoints exist inside public browser code.
            </p>
            <div className="mt-3 rounded bg-slate-100 p-3 font-mono text-[11px] text-slate-800 dark:bg-slate-950 dark:text-slate-200">
              <div className="flex items-center gap-1.5 font-semibold">
                <Terminal className="h-3.5 w-3.5" />
                <span>AWS Connected CLI Workflow (requires customer-deployed SAM stack):</span>
              </div>
              <div className="mt-1.5 space-y-1">
                <div>1. blastgraph-cloud --mode AWS_CONNECTED validate plan.json</div>
                <div>2. blastgraph-cloud --mode AWS_CONNECTED upload plan.json --authorizer &lt;fn&gt; --confirm-reviewed</div>
                <div>3. blastgraph-cloud --mode AWS_CONNECTED download &lt;upload_id&gt; --bucket &lt;bucket&gt; --out ./out</div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
