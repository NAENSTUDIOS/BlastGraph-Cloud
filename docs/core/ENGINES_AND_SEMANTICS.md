# Engines and Formal Security Semantics

## Engine 2 — IAM Semantic Subset
- **Supported:** Identity inline/managed policies (plus common AWS managed ARNs), S3/KMS/SQS resource policies, `AssumeRole` trust policies, IAM Permission Boundaries, Organization SCPs, `Action`/`NotAction`, `Resource`/`NotResource`, `Principal`/`NotPrincipal`, and deterministic `Bool`/`StringEquals`/`StringLike`/`IpAddress` conditions when static context is modeled.
- **Explicit Deny Precedence:** Any `Deny` across identity, resource, boundary, or SCP overrides all `Allow` statements (`EXPLICIT_DENY`).
- **Uncertainty:** `after_unknown`, redacted policies, unmodeled managed policy ARNs, or runtime conditions (e.g., `aws:PrincipalTag`, `aws:MultiFactorAuthPresent`) evaluate strictly to `INDETERMINATE`.

## Engine 3 — VPC Reachability Semantics
- Uses `ipaddress.ip_network` strictly for CIDR matching.
- **Shared VPC != Connectivity:** Reachability requires valid route tables, stateless NACL ingress + egress + ephemeral return port (`1024-65535`) checks in ascending rule order, and stateful Security Group egress/ingress checks.
- Missing/unknown routes, CIDRs, or `associate_public_ip_address` return `INDETERMINATE`.

## Engine 4–7 Invariants
- Attack paths containing any `INDETERMINATE` edge stay `INDETERMINATE` (`LOW` confidence) and never upgrade to `CONFIRMED_IN_MODEL`.
- Exact branch-and-bound hitting-set runs only within explicit control/path bounds (`16` controls / `64` paths / `50,000` steps); heuristic greedy fallback returns `APPROXIMATE`.
- Detection coverage returns `NOT_EVALUATED` when telemetry fixtures are omitted.
- SHA-256 digests in `manifest.json` verify byte integrity against the manifest only.
