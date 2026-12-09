# BlastGraph Cloud — Mode 1 Offline Installation & Operations Guide

## 1. Dual-Mode Guarantee

BlastGraph Cloud separates its two execution modes cleanly:

- **Mode 1 (`OFFLINE`, default):** Loopback HTTP server (`127.0.0.1`), local SQLite WAL (`blastgraph_cloud.db`), local storage, pinned `blastgraph_core-1.0.0` wheel, and built React Enterprise UI. **Zero AWS SDK usage, zero AWS credentials, zero internet traffic.**
- **Mode 2 (`AWS_CONNECTED`, opt-in):** Explicit `--mode AWS_CONNECTED` CLI workflows targeting customer-deployed AWS SAM infrastructure (`UploadAuthorizerFunction`, `AnalyzerFunction`, S3, DynamoDB, SNS). Zero automatic fallback between modes.

---

## 2. Clean Offline Installation (Windows PowerShell)

### Option A — From Release Archive (`BlastGraph-Cloud-v1.0.0-offline-win.zip`)

1. Verify checksum:
   ```powershell
   Get-FileHash .\BlastGraph-Cloud-v1.0.0-offline-win.zip -Algorithm SHA256
   ```
2. Extract and install cleanly without network access (`--no-index --no-deps` for Mode 1 Offline zero-AWS footprint):
   ```powershell
   Expand-Archive .\BlastGraph-Cloud-v1.0.0-offline-win.zip -DestinationPath .\BlastGraph-Cloud
   cd .\BlastGraph-Cloud
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install --no-index --find-links .\wheelhouse --no-deps blastgraph-core blastgraph-cloud
   ```
3. Launch Mode 1 Offline Server + UI:
   ```powershell
   .\Start-BlastGraph.ps1
   ```
4. Stop safely:
   ```powershell
   .\Stop-BlastGraph.ps1
   ```

### Option B — Disconnected CLI Analysis & Verification

```powershell
.\.venv\Scripts\python.exe -m blastgraph_cloud.cli validate .\tests\fixtures\scenario_1_bastion_to_rds.json
.\.venv\Scripts\python.exe -m blastgraph_cloud.cli analyze .\tests\fixtures\scenario_1_bastion_to_rds.json --data-dir .\.blastgraph-cloud --out .\local_out
.\.venv\Scripts\python.exe -m blastgraph_cloud.cli history --data-dir .\.blastgraph-cloud
```

---

## 3. Enabling Optional Local RBAC

```powershell
$env:BG_ADMIN_PW = "ReplaceWithStrongLocalPassword!"
.\.venv\Scripts\python.exe -m blastgraph_cloud.cli create-operator admin-1 --role ADMIN --password-env BG_ADMIN_PW
.\Start-BlastGraph.ps1 -RequireAuth
```
