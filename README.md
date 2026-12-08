# BlastGraph Cloud — Serverless Terraform Plan Analysis Service

**NAENSTUDIOS | Independent AWS Serverless Repository Consuming Pinned `blastgraph-core`**

BlastGraph Cloud validates authorized Terraform saved plan uploads (`uploads/<uuid>/plan.json`), issues short-lived 5-minute presigned S3 POST forms via an IAM-invoked Lambda authorizer, invokes the pinned immutable `blastgraph-core` wheel in memory inside AWS Lambda, stores deterministic redacted reports in private S3 (`reports/<uuid>/`), tracks idempotent state & repeat-version quota in DynamoDB (`PAY_PER_REQUEST` default), and optionally publishes strictly minimized SNS email summaries for confirmed `HIGH` / `CRITICAL` findings.

---

## Strict Boundaries

- **Files Only:** Never scans live AWS accounts, never collects customer IAM credentials for scanning, never runs Terraform, and never deploys fixes.
- **No Duplicated Engines:** Pins `vendor/blastgraph_core-1.0.0-py3-none-any.whl` (`SHA-256: def00b29b2948c6b12053d1a8112f9c187611f2d976bc6bf40b13389f8f6a3d5`).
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

## Windows PowerShell Quick Start (Local Validation Only)

> **Note:** Local tests run 100% mocked/stubbed via `botocore.stub` with zero AWS credentials or deployment.

```powershell
cd .\BlastGraph-Cloud

# 1. Run full lint, parity, reliability, security, and template validation suite
.\scripts\validate.ps1

# 2. Local CLI preflight validation (pinned core)
.\.venv\Scripts\python.exe -m blastgraph_cloud.cli validate .\tests\fixtures\scenario_1_bastion_to_rds.json
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), [docs/COST_MODEL.md](docs/COST_MODEL.md), and [docs/TEARDOWN.md](docs/TEARDOWN.md) before authorizing any deployment.
