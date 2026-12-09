# BlastGraph-Cloud — Stage 1 GitHub-First Architecture & Migration Assessment

**Date:** 2026-12-08 | **Status:** Stage 1 Verified

## 1. Current Dependency Audit (`.\BlastGraph-Cloud`)

Previously, `BlastGraph-Cloud/web` required `web_server.py` (`ThreadingHTTPServer` on `127.0.0.1:8765`), `sqlite_repository.py`, `local_storage.py`, `local_auth.py`, and `local_runner.py` to execute Terraform analysis and persist job history, while `BlastGraph-Cloud/pages/` only served a read-only precomputed JSON viewer.

## 2. Execution Architecture Comparison

| Criterion | Option A: Pyodide + Web Worker + IndexedDB (**SELECTED**) | Option B: SQLite WASM + OPFS | Option C: Desktop Loopback / Tauri |
|---|---|---|---|
| **GitHub Pages Header Compatibility** | **Full compatibility** (zero custom HTTP headers needed) | Requires `COOP: same-origin` + `COEP: require-corp` for `SharedArrayBuffer` / sync OPFS handles — **blocked on GitHub Pages** | Requires native OS download/binary |
| **Analysis Parity** | Runs unchanged `blastgraph_core-1.0.0-py3-none-any.whl` inside Web Worker | Same Pyodide or native binary | Native Python / Rust |
| **Cross-Browser Persistence** | Chrome, Edge, Firefox, Safari, Android/iOS Chromium | Complex OPFS Worker proxy needed | Local disk (`blastgraph_cloud.db`) |
| **Migration Choice** | **Primary GitHub Pages PWA Edition** | Not justified on static Pages | **Retained** via `Start-BlastGraph.ps1` & offline ZIP as optional local distribution |

## 3. Feature Mapping & Honest Limitations

| Feature | Previous Local Server Edition | New Browser-Native GitHub Pages PWA | Honest Boundary |
|---|---|---|---|
| **Engines 1–7 Analysis** | Python CLI / `LocalOfflineRunner` | `PyodideJobExecutor` Web Worker (`blastgraph_core-1.0.0-py3-none-any.whl`) | Byte-identical RFC 8785 core engine; emits all 13 live timestamped pipeline events |
| **Persistence & Job History** | SQLite WAL + local filesystem | **IndexedDB** (`blastgraph_cloud_offline_v1`: `jobs`, `reports`, `audit_log`, `quota`, `config`) | Browser origin-scoped storage (~50–150 KB/report); includes Export/Restore JSON backup, retention cleanup, quota handling, and corruption quarantine |
| **Authentication / Multi-User** | PBKDF2 HTTP Bearer sessions (`--require-auth`) | **Honest Local Workspace Mode** + optional client-side unlock passkey convenience | **Public static JS cannot enforce server RBAC or multi-user secrecy.** Explicitly documented in Auth & Mode settings; full PBKDF2 RBAC stays active when paired with optional Python server |
| **Alerts & SNS** | `LOCAL_HIGH_CRITICAL_ALERT` logged locally; SNS in Mode 2 | `BrowserAlertNotifier` (UI notifications + IndexedDB `audit_log`) | Zero fake SNS emails |
| **AWS Connected Mode** | `blastgraph-cloud --mode AWS_CONNECTED` CLI + SAM | Explicitly separated CLI + SAM docs (**never runs or stores AWS creds in browser JS**) | Unchanged; zero AWS secrets or SDK in public assets |

## 4. Storage, Performance & Migration Order

- **Estimated Browser Storage:** ~16.5 MB cached PWA static assets (`pyodide.asm.wasm`, `python_stdlib.zip`, `blastgraph_core-1.0.0-py3-none-any.whl`, React/ELK bundles) + ~50–150 KB per persisted job report in IndexedDB (100 monthly jobs ≈ 5–15 MB, well under Chromium/Firefox quotas).
- **Exact Migration Order:** Stage 2 (Core GitHub Pages PWA + code-split + subpath hardening) -> Stage 3 (Cloud browser service contracts + Web Worker Pyodide executor + 13 pipeline events + cancellation/restart) -> Stage 4 (IndexedDB schema/persistence/backup/restore/corruption recovery + browser HTML exporter + optional loopback auto-detect bridge) -> Stage 5 (Cloud full interactive PWA, manifest, SW, sample loader, deploy workflow) -> Stages 6–7 (Nexus Aurora polish, bundle split, security/perf hardening) -> Stage 8 (Full disconnected Chrome CDP subpath verification across all 6 viewports & session reload).
