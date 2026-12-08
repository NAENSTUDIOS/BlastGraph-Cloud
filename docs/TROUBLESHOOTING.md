# BlastGraph Cloud — Troubleshooting & Windows Execution Guide

## 1. Windows Smart App Control / Interpreter Execution

- If `.venv\Scripts\pytest.exe`, `.venv\Scripts\ruff.exe`, or generated console script shims are blocked by Smart App Control, invoke every tool in module form:
  ```powershell
  .\.venv\Scripts\python.exe -m pytest -v
  .\.venv\Scripts\python.exe -m ruff check src tests
  .\.venv\Scripts\python.exe -m ruff format --check src tests
  .\.venv\Scripts\python.exe -m blastgraph_cloud.cli validate .\tests\fixtures\scenario_1_bastion_to_rds.json
  ```
- Direct wrapper script alternative (prepends `./src` automatically):
  ```powershell
  .\.venv\Scripts\python.exe .\cli\blastgraph_cloud_cli.py validate .\tests\fixtures\scenario_1_bastion_to_rds.json
  ```

## 2. Upload & Authorization Errors

| Error / Exit Code | Cause | Resolution |
|---|---|---|
| `REVIEW_REQUIRED` (Exit `2`) | `upload` command invoked without `--confirm-reviewed`. | Manually inspect the plan for unmasked secrets (redaction is non-exhaustive) and re-run with `--confirm-reviewed`. |
| `MISSING --authorizer` | CLI `upload` requires `--authorizer <UploadAuthorizerFunctionNameOrArn>`. | Pass `--authorizer blastgraph-cloud-dev-upload-authorizer` (no public URL is created in v1). |
| `MONTHLY_QUOTA_EXCEEDED` (Exit `3`) | Monthly limit reached (`MonthlyQuotaLimit`, default `100`). | Wait for the next UTC billing month or inspect `QUOTA#YYYY-MM` in DynamoDB. |
| `PRESIGNED_POST_REUSE_QUOTA_EXCEEDED` (`REJECTED`) | Same 5-minute presigned POST form was reused multiple times and exhausted remaining monthly quota on the extra S3 `VersionId`. | Request a fresh single-use authorization via `--authorizer` once monthly quota allows. |
| `AWS_OR_AUTH_ERROR` (Exit `4`) | Missing/expired STS/SSO session or missing `lambda:InvokeFunction` permission. | Refresh SSO/STS credentials (`--profile <name>`) and attach `authorized-uploader.json`. |
| `INVALID_UPLOAD_URL` | Authorizer response returned a non-HTTPS or non-`.amazonaws.com` POST endpoint. | Check `UploadAuthorizerFunction` `BUCKET_NAME` and `AWS_REGION` configuration. |

## 3. Lambda Processing & Idempotency States

- `LEASE_ACTIVE`: Another concurrent Lambda invocation holds a valid 45-second lease for the same `(bucket, key, versionId)`. S3/Lambda retry succeeds cleanly or observes `ALREADY_TERMINAL`.
- `ALREADY_TERMINAL`: Version is already in `COMPLETED`, `REJECTED`, or `FAILED_PERMANENT`; duplicate delivery is skipped without re-running or double-notifying SNS.
- `FAILED_RETRYABLE`: Transient AWS read/write failure releases lease back cleanly for retry without burning terminal idempotency state.

## 4. Local SAM Packaging Checks

- `scripts/validate.ps1` runs Ruff lint/format, parity tests, security/redaction tests, CFN security/intrinsic validation, and `sam validate` / `sam build` if `sam` CLI is installed locally (skipped with notice when `sam` is absent).
- Ensure `.samignore` never ignores `requirements.txt`, `blastgraph_cloud_entrypoint.py`, `src/`, or `vendor/blastgraph_core-*.whl`.
