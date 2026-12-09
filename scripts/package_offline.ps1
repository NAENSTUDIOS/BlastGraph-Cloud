<#
.SYNOPSIS
    Creates a self-contained offline Windows release package (.zip + .sha256) for BlastGraph Cloud Mode 1 Offline.
#>
param(
    [string]$OutDir = "dist\release\BlastGraph-Cloud-v1.0.0-offline-win"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$RepoRoot = (Resolve-Path $PSScriptRoot\..).Path
Push-Location $RepoRoot
try {

$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    throw "Virtual environment Python not found at $PythonExe."
}

$WebDist = Join-Path $RepoRoot "web\dist"
if (-not (Test-Path (Join-Path $WebDist "index.html"))) {
    throw "Built Cloud UI not found at $WebDist. Run 'cd web; npm run build' first."
}

$StageRoot = Join-Path $RepoRoot $OutDir
if (Test-Path $StageRoot) { Remove-Item -Recurse -Force $StageRoot }
New-Item -ItemType Directory -Force -Path $StageRoot | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $StageRoot "wheelhouse") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $StageRoot "vendor") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $StageRoot "web") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $StageRoot "tests\fixtures") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $StageRoot "docs") | Out-Null

$BuilderPython = $PythonExe
$hasSetuptools = Test-Path (Join-Path $RepoRoot ".venv\Lib\site-packages\setuptools")
if (-not $hasSetuptools) {
    $SiblingPython = Join-Path $RepoRoot "..\BlastGraph\.venv\Scripts\python.exe"
    if (Test-Path $SiblingPython) {
        $BuilderPython = $SiblingPython
    } else {
        throw "setuptools is required to build blastgraph-cloud wheel cleanly offline."
    }
}

# Build blastgraph-cloud pure-Python wheel + include pinned blastgraph-core wheel
& $BuilderPython -m pip wheel --no-deps --no-build-isolation --wheel-dir (Join-Path $StageRoot "wheelhouse") .
if ($LASTEXITCODE -ne 0) { throw "Failed to build blastgraph-cloud wheel." }
Copy-Item -Force (Join-Path $RepoRoot "vendor\blastgraph_core-1.0.0-py3-none-any.whl") (Join-Path $StageRoot "wheelhouse\")
Copy-Item -Force (Join-Path $RepoRoot "vendor\blastgraph_core-1.0.0-py3-none-any.whl") (Join-Path $StageRoot "vendor\")

Copy-Item -Recurse -Force $WebDist (Join-Path $StageRoot "web\dist")
Copy-Item -Force (Join-Path $RepoRoot "tests\fixtures\*.json") (Join-Path $StageRoot "tests\fixtures\")
Copy-Item -Force (Join-Path $RepoRoot "Start-BlastGraph.ps1") $StageRoot
Copy-Item -Force (Join-Path $RepoRoot "Stop-BlastGraph.ps1") $StageRoot
Copy-Item -Force (Join-Path $RepoRoot "README.md") $StageRoot
Copy-Item -Force (Join-Path $RepoRoot "SECURITY.md") $StageRoot
Copy-Item -Force (Join-Path $RepoRoot "CHANGELOG.md") $StageRoot
Copy-Item -Recurse -Force (Join-Path $RepoRoot "docs\*") (Join-Path $StageRoot "docs\")

$ZipPath = "$StageRoot.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($StageRoot, $ZipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)

$Hash = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash.ToLowerInvariant()
Set-Content -Encoding UTF8 -Path "$ZipPath.sha256" -Value "$Hash  $(Split-Path -Leaf $ZipPath)"

Write-Output "Packaged Cloud offline bundle: $ZipPath"
Write-Output "SHA-256: $Hash"
} finally {
    Pop-Location
}
