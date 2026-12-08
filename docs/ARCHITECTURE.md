# BlastGraph Cloud Architecture

## Request & Processing Lifecycle

1. Operator runs `blastgraph-cloud validate` locally to run pinned `blastgraph-core` preflight checks and inspect redacted/unknown preview counts.
2. Operator passes `--confirm-reviewed` and `--authorizer <fn>` to `blastgraph-cloud upload`.
3. `blastgraph-cloud` invokes IAM-protected `UploadAuthorizerFunction` (`lambda:InvokeFunction`) with `{filename, content_length, sha256_base64}` — **zero API Gateway, zero Lambda Function URLs, zero anonymous endpoints**.
4. `UploadAuthorizerFunction` validates size (`1..5 MiB`), strict filename (`plan.json`), and SHA-256 digest, atomically executes a DynamoDB transaction incrementing `QUOTA#YYYY-MM` (default limit `100`) and creating `JOB#<uuid4>` (`consumed=False`), and returns a **5-minute (`300s`) S3 presigned POST** locked to:
   - exact key `uploads/<uuid4>/plan.json`
   - `Content-Type: application/json`
   - `x-amz-server-side-encryption: AES256`
   - `x-amz-checksum-sha256` matching the validated digest
   - `["content-length-range", 1, 5242880]`
5. `blastgraph-cloud` uploads the form strictly over HTTPS TLS (`urlparse.scheme == "https"` and AWS regional S3 endpoint) directly to private `PlanBucket`.
6. S3 `ObjectCreated` event (filtered strictly to `uploads/*.json`, never `reports/`) triggers `AnalyzerFunction`.
7. `AnalyzerFunction` acquires an atomic version lease (`VER#sha256(bucket/key#versionId)`), verifies `HeadObject` size `<= 5 MiB`, streams exact `VersionId` bytes in memory, and evaluates `consume_version_quota`:
   - **First version (`consumed: False -> True`)**: claims `JOB#<uuid4>` with zero double-charge.
   - **Reused presigned POST before 5-min expiry (subsequent `versionId`)**: detects `first_version_id != version_id`, charges an additional slot from `QUOTA#YYYY-MM`, or rejects with `PRESIGNED_POST_REUSE_QUOTA_EXCEEDED` if exhausted.
   - **Transient retries / stale lease recovery**: checks `VER#<ikey>.quota_charged` so one version never double-charges monthly quota.
8. `AnalyzerFunction` validates & invokes pinned `blastgraph.api.analyze_plan_bytes`, writes `reports/<uuid4>/{report.json,manifest.json,report-summary.json}`, marks `COMPLETED`, and conditionally publishes at most one redacted SNS alert if `confirmed_high_critical_count > 0`.
