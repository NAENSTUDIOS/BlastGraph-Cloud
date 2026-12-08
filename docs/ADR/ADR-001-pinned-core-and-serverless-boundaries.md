# ADR-001: Pinned Core Wheel & Single-Bucket Disjoint Prefix Serverless Isolation

## Status
Accepted (2026-12-08)

## Context
BlastGraph Cloud must reuse BlastGraph's deterministic security engines without copying analysis code or risking recursive Lambda invocations on generated report objects.

## Decision
1. Vendor and verify the immutable `blastgraph_core-1.0.0-py3-none-any.whl` wheel + SHA-256 checksum inside `BlastGraph-Cloud`.
2. Isolate S3 `uploads/` (triggers Lambda on `.json`) from `reports/` (writes `report.json`, `manifest.json`, `report-summary.json`, zero triggers) and validate strict `uploads/<uuid4>/plan.json` keys in code.
3. Default DynamoDB to `PROVISIONED` (2 RCU / 2 WCU) to leverage permanent Always Free allowances instead of un-covered On-Demand request charges.
