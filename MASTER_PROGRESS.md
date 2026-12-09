# BlastGraph-Cloud — GitHub-First Migration Progress Tracker

- [x] **v1.0.0 Baseline Preserved:** Mode 1 Offline Python/SQLite server (`web_server.py`, `sqlite_repository.py`, `local_runner.py`), Windows launchers (`Start-BlastGraph.ps1` / `Stop-BlastGraph.ps1`), offline ZIP package, Mode 2 AWS SAM stack & mocked tests untouched.
- [x] **Stage 1 — Architecture & Migration Assessment:** Completed (`docs/GITHUB-FIRST-MIGRATION-ASSESSMENT.md`).
- [x] **Stage 3 — Browser-Native Execution Engine:** Completed (`contracts.ts`, `worker/pyodide.worker.ts`, `worker/pyodideClient.ts`, `browserAdapters.ts` streaming 13 stage events + cancellation + worker restart).
- [x] **Stage 4 — Browser-Native IndexedDB Persistence:** Completed (`indexedDbPersistence.ts`, `browserHtmlExporter.ts`, `runtimeBackend.ts`, crash/corrupt recovery, quota, backup/restore, honest static workspace model).
- [x] **Stage 5 — Complete Interactive Cloud GitHub Pages PWA:** Completed (`manifest.webmanifest`, `sw.js`, SVG icons, sample fixture loader, `deploy-pages.yml` deploying full `web/dist`).
- [x] **Stage 6–7 — Nexus Aurora Visual Polish, Code-Splitting & Security Hardening:** Completed (`vite.config.ts` manualChunks, dynamic `elkjs`, `AuthAndModeView` trust disclosure, CSP `'wasm-unsafe-eval'`).
- [x] **Stage 8 — Disconnected Subpath Browser/Session-Restart Verification & Final Release Readiness:** Completed (`/BlastGraph-Cloud/` SW `15`-asset cache + HTTP-server-stopped cold restart + IndexedDB job recovery & reopened report verified, `0px` horizontal overflow across 6 viewports, `0` external URLs/errors).
