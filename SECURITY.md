# Security Policy — BlastGraph Cloud

## Controls Implemented

1. **Private S3 Lockdown:** Public access blocked across all 4 settings, `BucketOwnerEnforced`, TLS-only bucket policy denying `aws:SecureTransport: false`, SSE-S3 encryption, and bucket versioning.
2. **Non-Recursive Event Trigger:** S3 notification triggers Lambda exclusively on prefix `uploads/` and suffix `.json`; `reports/` writes never trigger Lambda.
3. **Untrusted Input Bounds:** `HeadObject` size verification before body streaming (`<= 5 MiB`), strict UTF-8, duplicate JSON key rejection, nesting depth `<= 64`, `resource_changes <= 2,000`, and `uploads/<uuid4>/plan.json` regex enforcement.
4. **No Secret Echoing:** Input validation errors use safe enum codes only; CloudWatch logs scrub secret patterns; SNS alerts carry only `upload_id`, UTC timestamp, confirmed count, `rule_id`s, and at most 10 truncated resource addresses.
5. **Short-Lived Auth Only:** CLI uses existing AWS Identity Center / STS profiles (`--profile`), never static access keys.

## Reporting Issues

Do not disclose AWS account IDs, ARNs, keys, or unredacted Terraform plans. Report issues to NAENSTUDIOS maintainers.
