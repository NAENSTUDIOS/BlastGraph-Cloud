$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$VendorWheel = Join-Path $RepoRoot "vendor\blastgraph_core-1.0.0-py3-none-any.whl"
$WebPublic = Join-Path $RepoRoot "web\public"
$WheelDestDir = Join-Path $WebPublic "wheels"
$ScenarioDestDir = Join-Path $WebPublic "scenarios"
$PyodideDestDir = Join-Path $WebPublic "pyodide"

if (-not (Test-Path $VendorWheel)) {
    throw "Pinned Core wheel not found at $VendorWheel."
}

New-Item -ItemType Directory -Force -Path $WheelDestDir | Out-Null
New-Item -ItemType Directory -Force -Path $ScenarioDestDir | Out-Null
New-Item -ItemType Directory -Force -Path $PyodideDestDir | Out-Null

Copy-Item -Force $VendorWheel (Join-Path $WheelDestDir "blastgraph_core-1.0.0-py3-none-any.whl")
Copy-Item -Force (Join-Path $RepoRoot "tests\fixtures\*.json") $ScenarioDestDir

$CandidatePyodideDirs = @(
    (Join-Path $RepoRoot "web\node_modules\pyodide"),
    (Join-Path $RepoRoot "..\BlastGraph\web\node_modules\pyodide"),
    (Join-Path $RepoRoot "..\BlastGraph\web\public\pyodide")
)

$PyodideSrc = $CandidatePyodideDirs | Where-Object { Test-Path (Join-Path $_ "pyodide.asm.wasm") } | Select-Object -First 1
if (-not $PyodideSrc) {
    throw "Local Pyodide runtime assets not found in any expected directory."
}

$pyodideFiles = @(
    "pyodide.js",
    "pyodide.mjs",
    "pyodide.asm.js",
    "pyodide.asm.wasm",
    "python_stdlib.zip",
    "pyodide-lock.json",
    "package.json"
)
foreach ($pf in $pyodideFiles) {
    $src = Join-Path $PyodideSrc $pf
    if (Test-Path $src) {
        Copy-Item -Force $src (Join-Path $PyodideDestDir $pf)
    }
}

Write-Output "Synced pinned blastgraph-core wheel, fixtures, and Pyodide runtime from '$PyodideSrc' to web/public/."
