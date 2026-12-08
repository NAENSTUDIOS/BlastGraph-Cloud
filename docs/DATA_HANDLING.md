# Data Handling, Redaction & Retention

- **Ingestion Redaction:** Uploaded plans are parsed in Lambda memory using pinned `blastgraph-core`; Terraform `*_sensitive` attributes and high-risk secret key names/signatures are redacted prior to graph evaluation or S3 report persistence. Automated secret detection is explicitly documented as **non-exhaustive**, requiring `--confirm-reviewed` on CLI upload.
- **No Raw Plan Persistence in Reports/Logs/DDB:** `report.json`, `report-summary.json`, DynamoDB records, CloudWatch Logs, and SNS messages never store raw uploaded plans or secret values.
- **Retention:** S3 current/noncurrent object lifecycle (`7` days), multipart abort (`1` day), DynamoDB TTL (`expires_at`, `7` days), and CloudWatch LogGroup retention (`7` days).
- **Asynchronous Deletion Notice:** S3 Lifecycle expiration and DynamoDB TTL deletion are asynchronous background processes (AWS may take up to ~48 hours past expiry to purge items) and are **not** substitutes for running `scripts/teardown.ps1` when retiring an environment.
