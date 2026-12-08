# Cloud Security & IAM Architecture

## Trust Boundaries

1. **Client -> UploadAuthorizer -> S3 (5-Min Presigned POST):** Authorized IAM principal invokes `UploadAuthorizerFunction` (`lambda:InvokeFunction`, no API Gateway, no Function URL). Client has zero direct `s3:PutObject` IAM rights and receives a 300-second presigned S3 POST pinned to `uploads/<uuid4>/plan.json`, `Content-Type: application/json`, `AES256`, `x-amz-checksum-sha256`, and `<= 5 MiB`, sent strictly over HTTPS TLS (`aws:SecureTransport`).
2. **S3 -> AnalyzerFunction:** Filtered `ObjectCreated` event on `uploads/*.json` only (non-recursive). `AnalyzerFunction` enforces `HeadObject` size bounds before streaming exact `VersionId` bytes and tracks presigned-POST reuse versions in DynamoDB so reused forms before expiry consume quota per version.
3. **Lambda IAM Least Privilege (`infrastructure/template.yaml`):**
   - `UploadAuthorizerExecutionRole`: `s3:PutObject` on `uploads/*` only (required for presigning POST), `dynamodb:PutItem`/`UpdateItem` on `StateTable` only, explicit `UploadAuthorizerLogGroup` write only. Zero `s3:GetObject`, zero `s3:ListBucket`, zero `sns:Publish`, zero wildcards.
   - `AnalyzerExecutionRole`: `s3:GetObject`/`GetObjectVersion`/`HeadObject` on `uploads/*`, `s3:PutObject` on `reports/*`, `dynamodb:GetItem`/`PutItem`/`UpdateItem` on `StateTable`, `sns:Publish` on `AlertTopic`, explicit `AnalyzerLogGroup` write only.
   - Zero `*` IAM actions and zero `ec2:*`, `iam:*`, `vpc:*`, `cloudtrail:*`, or `bedrock:*` discovery/mutation permissions anywhere.
4. **Reference Policies:** See `infrastructure/policies/authorized-uploader.json`, `report-reader.json`, and `deployment-role-scope.json`.
