$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$TemplateFile = Join-Path $RepoRoot "infrastructure\template.yaml"

$EntryFile = Join-Path $RepoRoot "blastgraph_cloud_entrypoint.py"

if (-not (Test-Path $VenvPython)) {
    throw "Virtual environment Python not found at $VenvPython"
}

Write-Output "=== 1. Ruff Lint Check ==="
& $VenvPython -m ruff check (Join-Path $RepoRoot "src") (Join-Path $RepoRoot "tests") (Join-Path $RepoRoot "cli") (Join-Path $RepoRoot "core\src") (Join-Path $RepoRoot "core\tests") $EntryFile
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "=== 1b. Ruff Format Check ==="
& $VenvPython -m ruff format --check (Join-Path $RepoRoot "src") (Join-Path $RepoRoot "tests") (Join-Path $RepoRoot "cli") (Join-Path $RepoRoot "core\src") (Join-Path $RepoRoot "core\tests") $EntryFile
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "=== 2. Pytest Core + Cloud Suites ==="
& $VenvPython -m pytest -v (Join-Path $RepoRoot "core\tests") (Join-Path $RepoRoot "tests")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "=== 3. SAM CLI Check (Optional if SAM installed) ==="
$samCmd = Get-Command sam -ErrorAction SilentlyContinue
if ($samCmd) {
    Push-Location $RepoRoot
    try {
        sam validate --template-file $TemplateFile --lint
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        sam build --template-file $TemplateFile
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }
} else {
    Write-Output "INFO: AWS SAM CLI ('sam') is not installed on this machine; skipped sam validate/build (template YAML + security assertions verified via pytest)."
}

Write-Output "=== VALIDATION COMPLETE ==="
