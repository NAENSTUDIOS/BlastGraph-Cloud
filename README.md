# BlastGraph Cloud — Serverless Terraform Plan Analysis Service

**NAENSTUDIOS | Independent AWS Serverless Repository Consuming Pinned `blastgraph-core`**

BlastGraph Cloud validates authorized Terraform saved plan uploads (`uploads/<uuid>/plan.json`), issues short-lived 5-minute presigned S3 POST forms via an IAM-invoked Lambda authorizer, invokes the pinned immutable `blastgraph-core` wheel in memory inside AWS Lambda, stores deterministic redacted reports in private S3 (`reports/<uuid>/`), tracks idempotent state & repeat-version quota in DynamoDB (`PAY_PER_REQUEST` default), and optionally publishes strictly minimized SNS email summaries for confirmed `HIGH` / `CRITICAL` findings.

---

## Strict Boundaries

- **Files Only:** Never scans live AWS accounts, never collects customer IAM credentials for scanning, never runs Terraform, and never deploys fixes.
- **No Duplicated Engines:** Pins `vendor/blastgraph_core-1.0.0-py3-none-any.whl` (`SHA-256: 176bfafdc5d84372d86b0786dfac90067bcc83c6fb8334cc0761af6ecf02c9a7`).
- **No Public V1 API:** Zero API Gateway, Lambda Function URL, EC2, NAT Gateway, ALB, RDS, or Bedrock resources. `UploadAuthorizerFunction` is invoked strictly via AWS IAM (`lambda:InvokeFunction`).
- **Least Privilege:** Authorizer presigns `uploads/*` only (`300s`, `<= 5 MiB`, `AES256`, `x-amz-checksum-sha256`); Analyzer reads only `uploads/*`, writes only `reports/*`, updates only its own DynamoDB table, publishes only to its own SNS topic, and writes logs to explicit 7-day CloudWatch LogGroups.

---

## Architecture

```mermaid
flowchart LR
  U["Authorized CLI User (SSO/STS Profile)"] -->|"lambda:InvokeFunction (IAM only)"| AUTH["UploadAuthorizerFunction (arm64, 5-min S3 POST + Atomic Quota/Job)"]
  AUTH -->|"5-min HTTPS Presigned POST Policy"| U
  U -->|"HTTPS TLS multipart POST (uploads/<uuid>/plan.json)"| S3U["Private S3 Bucket (uploads/)"]
  S3U -->|"S3 ObjectCreated (.json under uploads/ only)"| LAM["AnalyzerFunction (arm64, concurrency=2, pinned core)"]
  LAM <-->|"HeadObject/GetObject exact VersionId"| S3U
  LAM <-->|"Conditional Lease, Reuse Quota & State (7d TTL)"| DDB["DynamoDB State Table (PAY_PER_REQUEST)"]
  LAM -->|"PutObject reports/<uuid>/* (no trigger)"| S3R["Private S3 Bucket (reports/)"]
  LAM -->|"Once per terminal version if confirmed HIGH/CRITICAL > 0"| SNS["SNS Topic (Redacted Email)"]
  LAM --> CW["CloudWatch Logs (7d) + 2 Alarms + $5 Budget"]
```

---

## Windows PowerShell Quick Start

> **Dual-Mode Architecture:** BlastGraph Cloud defaults to **Mode 1 (`OFFLINE`)** with zero AWS credentials or internet calls, and supports **Mode 2 (`AWS_CONNECTED`)** via explicit `--mode AWS_CONNECTED` CLI flags against customer-deployed SAM infrastructure (zero silent fallback between modes).

```powershell
cd .\BlastGraph-Cloud

# 1. Sync pinned core wheel, Pyodide runtime, and fixtures & build Serverless GitHub Pages PWA
.\scripts\sync_web_assets.ps1
cd .\web; npm run typecheck; npm test; npm run build; cd ..

# 2. Validate Python backend parity, offline SQLite/HTTP & SAM security tests
.\scripts\validate.ps1

# 3. Optional Windows Loopback Desktop Server Launch (alternative to GitHub Pages PWA)
.\Start-BlastGraph.ps1
.\Stop-BlastGraph.ps1

# 4. Mode 1 Offline CLI analysis (persists to SQLite WAL + exports JSON & HTML)
.\.venv\Scripts\python.exe -m blastgraph_cloud.cli analyze .\tests\fixtures\scenario_1_bastion_to_rds.json --out .\local_out

# 5. Package Offline Windows Release Archive (.zip + .sha256)
.\scripts\package_offline.ps1

# 6. Optional local RBAC operator provisioning (-RequireAuth on Start-BlastGraph.ps1)
$env:BG_ADMIN_PW = "ReplaceWithStrongPassword!"
.\.venv\Scripts\python.exe -m blastgraph_cloud.cli create-operator admin-1 --role ADMIN --password-env BG_ADMIN_PW
```

See [docs/GITHUB-FIRST-MIGRATION-ASSESSMENT.md](docs/GITHUB-FIRST-MIGRATION-ASSESSMENT.md), [docs/OFFLINE-INSTALL.md](docs/OFFLINE-INSTALL.md), [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), [docs/COST_MODEL.md](docs/COST_MODEL.md), [docs/TEARDOWN.md](docs/TEARDOWN.md), [docs/SBOM-AND-LICENSES.md](docs/SBOM-AND-LICENSES.md), and the embedded Core engine docs under [docs/core/](docs/core/ENGINES_AND_SEMANTICS.md).

> **Unified Platform:** This repository now consolidates the pure-Python zero-cloud 7-engine core (`core/src/blastgraph`, `core/tests`, `core/fixtures`) with the full BlastGraph-Cloud UI (GitHub Pages Browser PWA using Pyodide WASM + IndexedDB, Windows Loopback SQLite + RBAC desktop server, PDF/JSON plan ingestion, External Report SHA-256 verification, Engine 6 Detection Matrix, SVG/HTML/JSON export, and opt-in `--mode AWS_CONNECTED` SAM deployment).
