# BlastGraph Cloud — AWS Services Inventory

**Target Region:** `ap-south-1` | **Billing Assumption:** Paid AWS account (`PAY_PER_REQUEST` DynamoDB default; zero Free Tier assumptions)

Every AWS resource deployed by [infrastructure/template.yaml](../infrastructure/template.yaml) belongs strictly to the BlastGraph Cloud pipeline. No customer AWS resource discovery, EC2, NAT Gateway, VPC, API Gateway, Lambda Function URL, RDS, CloudTrail API, or Bedrock resources exist.

## Deployed Resources (12 Conditional/Core Logical Resources)

| Logical ID | AWS Resource Type | Role & Least-Privilege Scope |
|---|---|---|
| `PlanBucket` | `AWS::S3::Bucket` | Private bucket (`BlockPublicAcls/Policy`, `IgnorePublicAcls`, `RestrictPublicBuckets`, `BucketOwnerEnforced`, `AES256`, `Versioning: Enabled`, 7d retention lifecycle, 1d multipart abort). |
| `PlanBucketPolicy` | `AWS::S3::BucketPolicy` | Explicitly denies any request where `aws:SecureTransport == "false"`. |
| `StateTable` | `AWS::DynamoDB::Table` | Stores atomic upload reservations (`JOB#<upload_id>`), monthly quotas (`QUOTA#YYYY-MM`), and version idempotency leases (`VER#<key>`). Defaults to `PAY_PER_REQUEST` billing with 7-day TTL (`expires_at`). |
| `AlertTopic` | `AWS::SNS::Topic` | Receives strictly redacted email summaries once per completed upload with confirmed `HIGH`/`CRITICAL` findings. |
| `AlertSubscription` | `AWS::SNS::Subscription` | Conditionally created only when `NotificationEmail` parameter is provided (`HasNotificationEmail`). |
| `AnalyzerLogGroup` | `AWS::Logs::LogGroup` | Explicit 7-day CloudWatch log retention (`/aws/lambda/blastgraph-cloud-<env>-analyzer`). |
| `AnalyzerExecutionRole` | `AWS::IAM::Role` | Read-only `uploads/*`, write-only `reports/*`, `Get/Put/UpdateItem` on `StateTable`, `sns:Publish` on `AlertTopic`, logs to `AnalyzerLogGroup`. |
| `AnalyzerFunction` | `AWS::Serverless::Function` | `python3.12` on `arm64`, 512 MB, 30s timeout, `ReservedConcurrentExecutions: 2`, triggered strictly by `s3:ObjectCreated:*` on `uploads/*.json` (never `reports/`). Uses `blastgraph_cloud_entrypoint.analyze_handler`. |
| `AnalyzerErrorsAlarm` | `AWS::CloudWatch::Alarm` | Alerts when `AnalyzerFunction` Lambda `Errors >= 1` over a 300s period. |
| `UploadAuthorizerLogGroup` | `AWS::Logs::LogGroup` | Explicit 7-day CloudWatch log retention (`/aws/lambda/blastgraph-cloud-<env>-upload-authorizer`). |
| `UploadAuthorizerExecutionRole` | `AWS::IAM::Role` | Write-only `s3:PutObject` presign target on `uploads/*`, transactional `Put/UpdateItem` on `StateTable`, logs to `UploadAuthorizerLogGroup`. Zero `s3:GetObject`, `s3:ListBucket`, or `sns:Publish`. |
| `UploadAuthorizerFunction` | `AWS::Serverless::Function` | `python3.12` on `arm64`, 256 MB, 10s timeout, invoked via IAM `lambda:InvokeFunction` only. Issues 300s presigned POST forms backed by atomic quota reservations via `blastgraph_cloud_entrypoint.authorize_handler`. |
| `UploadAuthorizerErrorsAlarm` | `AWS::CloudWatch::Alarm` | Alerts when `UploadAuthorizerFunction` Lambda `Errors >= 1` over a 300s period. |
| `MonthlyCostBudget` | `AWS::Budgets::Budget` | Conditional `$5` USD monthly budget with alerts at 50%, 80%, and 100% when `NotificationEmail` is set. |

## Client IAM Policy

- [infrastructure/policies/authorized-uploader.json](../infrastructure/policies/authorized-uploader.json): Grants `lambda:InvokeFunction` on `UploadAuthorizerFunction` only (zero direct S3 write permissions needed to obtain presigned POSTs).
- [infrastructure/policies/report-reader.json](../infrastructure/policies/report-reader.json): Read-only access to `reports/*` and `dynamodb:GetItem` on `StateTable`.
