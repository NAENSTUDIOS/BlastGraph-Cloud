# Cost Model & Billing Gate (`ap-south-1` Mumbai — Paid AWS Account)

> **Never assume AWS is free.** On an existing **Paid AWS account**, assume all usage can be billable without Free Tier or promotional credits. Always check AWS Billing & Cost Management, credits/expiry, and Tax Settings before authorizing any deployment.

## Account Plan & Tax Context

- **Existing Paid AWS Account (`ap-south-1`):** Assume no `$200` new-account credits and do not rely on Free Tier exemptions in cost budgeting.
- **India GST:** **18% Goods and Services Tax (GST)** applies to taxable AWS charges in India (e.g., INR conversion below shown for planning at ~₹85/USD; verify exact invoice FX and GSTIN/PAN settings in AWS Billing).

## Official `ap-south-1` Unit Rates (Paid Baseline Reference)

| Component | `ap-south-1` Unit Rate (Pre-GST USD) | Paid Design Decision |
|---|---|---|
| **DynamoDB** | On-Demand: `~$0.285 / 1M RRU`, `~$1.425 / 1M WRU`, `$0.285 / GB-mo`. Provisioned: `$0.000148 / RCU-hr`, `$0.00074 / WCU-hr` | **Default `PAY_PER_REQUEST`**: ~`$0.00` idle request floor (vs `~$1.30/mo` continuous baseline for 2 RCU / 2 WCU Provisioned); optional `PROVISIONED` 2R/2W switch if sustained high throughput is preferred |
| **Lambda (`arm64`)** | `$0.20 / 1M req`, `$0.0000133334 / GB-s` | Two `arm64` functions: `UploadAuthorizerFunction` (256 MB, 10s) + `AnalyzerFunction` (512 MB, 30s), both `ReservedConcurrentExecutions=2` |
| **S3 Standard** | `~$0.025 / GB-mo`, PUT/POST `$0.005 / 1k req`, GET/HEAD `$0.0004 / 1k req` | 7-day bucket expiration + noncurrent version expiration + 1-day multipart abort |
| **SNS Standard** | `$0.50 / 1M publishes`, `~$2.00 / 100k emails` | Fires at most once per terminal version run only when `confirmed_high_critical_count > 0` |
| **CloudWatch Logs & Alarms** | `~$0.67 / GB ingest`, `~$0.03 / GB-mo storage`, `$0.10 / standard alarm-mo` | 7-day retention on 2 explicit LogGroups + 2 standard Error alarms (`$0.20/mo` baseline if billed outside Free Tier) |
| **AWS Budgets** | First 2 budgets free (`$0.02 / day` beyond 2) | 1 monthly `$5.00` budget (`50% / 80% / 100%` email alerts) |

## Monthly Scenario Estimates (`ap-south-1`, `PAY_PER_REQUEST`, Zero Free-Tier Assumption)

Assumes average `2 MiB` uploaded plan + `1 MiB` generated artifacts stored for 7 days (`7/30` GB-mo ratio), 100% alarm baseline included (`$0.20/mo` for 2 alarms), and 1 SNS alert on 50% of runs:

| Monthly Volume (`MonthlyQuotaLimit=100` default) | Variable Compute/Storage/DB/S3 | Alarms Baseline (0 Free Tier) | Total Pre-GST (USD) | Total Incl. 18% GST (USD / approx INR) |
|---|---|---|---|---|
| **20 uploads / mo** (Dev verification) | `~$0.001` | `$0.200` | `~$0.201` | `~$0.237` (~₹20) |
| **100 uploads / mo** (`v1` default cap) | `~$0.004` | `$0.200` | `~$0.204` | `~$0.241` (~₹21) |
| **1,000 uploads / mo** (Elevated quota override) | `~$0.042` | `$0.200` | `~$0.242` | `~$0.286` (~₹24) |

*(Note: If an existing account has unused monthly Always Free alarms/Lambda/DynamoDB allowances, actual invoice can be lower, down toward the `$0.001–$0.04/mo` S3/SNS variable cost. Never rely on Free Tier when planning paid-account budgets.)*

## Important Spend Safeguards & Limitations

- Quotas (`MonthlyQuotaLimit=100`), `ReservedConcurrentExecutions=2`, and the `$5` AWS Budget alert limit blast radius, **not guarantee a hard $0 bill** (e.g., CloudWatch alarms accrue monthly, and repeated AWS callers still incur Lambda/S3 request charges before application checks reject).
- Run `.\scripts\teardown.ps1` promptly when testing is complete to delete S3 objects/versions and remove recurring alarms/stack state.
