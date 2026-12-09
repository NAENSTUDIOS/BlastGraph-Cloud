# BlastGraph User Guide (Offline Workbench, CLI & Cloud Integration)

**NAENSTUDIOS | High-Precision Cloud Infrastructure Security Intelligence Platform**

---

## 1. What BlastGraph Is & Who Uses It

BlastGraph analyzes **saved Terraform plan JSON files** offline (locally in Python CLI or 100% locally in your browser via Pyodide WebAssembly) to uncover real network reachability, IAM privilege paths, service-specific security gaps, detection blind spots, and mathematically verified minimum-cost remediations **before you provision**.

- **Cloud Security & AppSec Engineers:** Identify confirmed attack paths to critical databases, S3 buckets, and secrets.
- **Cloud & Platform Engineers:** Inspect security groups, stateless NACLs, routing tables, and VPC isolation with exact RFC 6901 JSON Pointers back to Terraform resources.
- **DevSecOps Engineers:** Gate CI/CD pipelines offline with deterministic `RFC8785-JCS` evidence bundles and non-exhaustive secret redaction.
- **Detection Engineers:** Evaluate modeled graph relationships against synthetic CloudTrail, VPC Flow Log, and rule fixtures—never assuming telemetry exists when omitted.

**Hard Security Boundaries:** BlastGraph (`BlastGraph/`) NEVER imports AWS SDKs, NEVER connects to live AWS accounts, NEVER executes Terraform, and NEVER applies infrastructure changes.

---

## 2. Generating a Terraform Saved Plan JSON Safely

Always generate a plan locally with Terraform and convert it cleanly to JSON:

```bash
terraform init -backend=false   # or normal initialized workspace
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > plan.json
```

> **Sensitive Data Warning:** Terraform saved plan JSON can contain credentials, database passwords (`password`), tokens, or private keys inside `change.after` or `configuration`. BlastGraph redacts sensitive attributes (`after_sensitive`) and common key patterns during ingestion, **but automated redaction is non-exhaustive**. Always review plan contents before sharing or uploading to BlastGraph Cloud.

- **Supported Plan Formats:** Terraform `format_version` `"1.0"`, `"1.1"`, `"1.2"`.
- **Limits:** `5 MiB` maximum payload, strict UTF-8, duplicate JSON key rejection, nesting depth `<= 64`, `resource_changes <= 2000`.

---

## 3. Installation & Running BlastGraph Offline

### Python CLI (`BlastGraph/`)

```powershell
cd C:\Users\nasir\OneDrive\Desktop\BlastGraph-Workspace\BlastGraph

# Validate & preview sensitive redactions / unknown fields
.\.venv\Scripts\python.exe -m blastgraph.cli validate .\fixtures\scenario_1_bastion_to_rds.json

# Run all 7 engines and write report.json, manifest.json, report-summary.json
.\.venv\Scripts\python.exe -m blastgraph.cli analyze .\fixtures\scenario_1_bastion_to_rds.json --out .\out_s1
```

Optional flags: `--telemetry <telemetry_fixture.json>`, `--select-controls REM-1,REM-2`.

### Browser Workbench (`BlastGraph/web/`)

Open the bundled React + Pyodide WASM workbench (`npm run dev` / `npm run preview`). Everything runs locally inside a dedicated browser Web Worker using the exact compiled `blastgraph_core` wheel—zero plan bytes leave your device.

---

## 4. Understanding the 7 Engines & Engine Statuses

Every `report.json` records explicit execution status per engine under `engine_statuses`:

| Engine | What It Computes | Status Values Possible |
|---|---|---|
| **1. Terraform Plan Compiler** | Parses JSON safely, redacts secrets, tracks `after_unknown`, normalizes assets, identities, policies & network nodes. | `EVALUATED` |
| **2. IAM Governance** | Evaluates Identity/Managed/Inline/Resource/Trust/Boundary/SCP subset with explicit `Deny` precedence and `INDETERMINATE` unknown handling. | `EVALUATED`, `NOT_APPLICABLE` (0 principals/policies) |
| **3. VPC Reachability** | Models CIDR routes, IGW/NAT, stateless NACLs (including `1024-65535` return traffic), and stateful SGs—never inferring reachability from VPC co-location. | `EVALUATED`, `NOT_APPLICABLE` (0 network constructs) |
| **4. Attack Graph** | Constructs directed nodes/edges with stable structural `PATH-<10-hex>` IDs and bounded simple-path traversal (`max_hops=8`). | `EVALUATED`, `NOT_APPLICABLE` |
| **5. Remediation Solver** | Generates edge-specific controls, solves weighted hitting-set (`OPTIMAL` exact branch-and-bound within bounds; `APPROXIMATE` greedy fallback), and re-simulates the graph preserving severed edges as `SIMULATED_BLOCKED`. | `EVALUATED`, `NOT_APPLICABLE` |
| **6. Detection Coverage** | Compares graph edges against optional synthetic CloudTrail/Flow Log/rule fixtures. | `NOT_EVALUATED`, `EVALUATED`, `NOT_APPLICABLE`, `FAILED` |
| **7. Evidence & Manifest** | Synthesizes findings with context-aware guidance, target-accurate JSON Pointers, real `perf_counter_ns()` timings, and `RFC8785-JCS` SHA-256 digests. | `EVALUATED` |

**Crucial Guarantee:** `NOT_APPLICABLE` or `NOT_EVALUATED` with zero findings NEVER means an engine passed or certified security!

---

## 5. Severity vs. Confidence vs. Classification

- **Classification** (*Can our model prove this?*):
  - `CONFIRMED_IN_MODEL`: All required attributes and policies along the edge/path are concrete and permit access in our static model (*never confused with live exploitability*).
  - `POTENTIAL`: Path involves heuristic assumptions or scoped conditions (e.g. wildcard bucket policy with a `Condition` key).
  - `INDETERMINATE`: Depends on `after_unknown`, redacted, or unsupported semantics—NEVER silently dropped or promoted to confirmed.
- **Severity (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO`):** Security impact rating (e.g., Internet-to-database in <= 3 hops = `CRITICAL`).
- **Confidence (`HIGH` / `MEDIUM` / `LOW`):** Model certainty independently tracked from Severity.

---

## 6. Understanding Remediation Simulation & Verification

1. **Before Simulation:** Review `graph.confirmed_path_count`, `potential_path_count`, and `indeterminate_path_count`.
2. **During Simulation:** Toggle proposed controls (or view the solver's minimum-cost selection). BlastGraph re-runs Engine 3/4 in `SIMULATED` mode:
   - Severed edges keep their original edge `id` inside `remediation.simulated_graph.simulated_blocked_edges` with `original_decision`, `simulated_decision: "SIMULATED_BLOCKED"`, `applied_control_id`, and `supporting_evidence`.
   - Unmitigated internal relationships (e.g., `bastion -> database`) stay visible inside `remediation.simulated_graph.edges`.
   - Solver optimization targets `CONFIRMED_AND_POTENTIAL_PATHS` cleanly while reporting `residual_targeted_paths` separately from `residual_indeterminate_paths`.

---

## 7. Evidence Export & SHA-256 Verification

- `manifest.json` records `input_sha256` and `report_sha256` (computed over `RFC8785-JCS` canonical bytes excluding documented wall-clock timings `metadata.engine_timings_ms` / `metadata.timings_ms`), plus `serialized_report_sha256`.
- Import exported `report.json` + `manifest.json` back into **Intake & Demo Hub** or inspect in the **Manifest** screen to verify byte-level integrity locally via WebCrypto.

---

## 8. Troubleshooting & BlastGraph Cloud Integration

- **Duplicate JSON keys / `after_unknown` errors:** Terraform plans containing `after_unknown` remain analyzable and surface explicit `INDETERMINATE` notices. Duplicate JSON keys fail immediately (`DUPLICATE_JSON_KEY`).
- **Pyodide / Offline Mode:** All `.whl` and `.wasm` assets are bundled in `web/public/`; zero runtime CDNs are required.
- **BlastGraph Cloud (`../BlastGraph-Cloud`):** When using the optional separate serverless AWS pipeline, uploads are preflight-validated locally with pinned `blastgraph-core`, authorized via IAM-invoked 5-minute presigned S3 POST (`--authorizer`), and stored strictly under `reports/<upload_id>/`—never scanning live AWS accounts.
