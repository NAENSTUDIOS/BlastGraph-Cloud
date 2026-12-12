# Changelog — BlastGraph Cloud

## [1.0.0] - 2026-12-08
### Added
- Independent AWS serverless implementation consuming pinned `blastgraph-core==1.0.0` wheel (`SHA-256: fa2ea3bdb7e01d0c7e19cb9b150ae1dbcee0110ad94e37bebb3c97c4d94734ae`).
- Key validation, `HeadObject` size guard, duplicate-key/schema preflight, and redacted SNS/CloudWatch formatting.
- Conditional DynamoDB state machine (`PROCESSING`, `COMPLETED`, `REJECTED`, `FAILED_TRANSIENT`, `FAILED_PERMANENT`), stale lease recovery, monthly quota guard, and single-send notification claim.
- Authenticated CLI (`validate`, `upload`, `status`, `report`, `download`) with `--confirm-reviewed` safety gate.
- AWS SAM template (`infrastructure/template.yaml`), least-privilege IAM reference policies, PowerShell operational scripts (`validate.ps1`, `deploy.ps1`, `teardown.ps1`), and automated template security tests.
