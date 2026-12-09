<#
.SYNOPSIS
    One-click offline launcher for BlastGraph Cloud (Mode 1 Offline Edition).
.DESCRIPTION
    Starts the local loopback HTTP/SQLite backend server and built React Enterprise UI,
    validates required offline artifacts, guards against port conflicts and duplicate runs,
    verifies /api/health readiness, and opens the default browser.
#>
param(
    [int]$Port = 8765,
    [string]$DataDir = ".blastgraph-cloud",
    [switch]$RequireAuth,
    [switch]$NoBrowser,
    [switch]$ForceRestart
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path $PSScriptRoot).Path
$PidFile = Join-Path $RepoRoot ".blastgraph-cloud.pid"
$WebDist = Join-Path $RepoRoot "web\dist"
$ResolvedDataDir = if ([System.IO.Path]::IsPathRooted($DataDir)) { $DataDir } else { Join-Path $RepoRoot $DataDir }

function Find-PythonExe {
    $venvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (Test-Path $venvPy) { return $venvPy }
    $cleanVenvPy = Join-Path $RepoRoot ".venv_clean\Scripts\python.exe"
    if (Test-Path $cleanVenvPy) { return $cleanVenvPy }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -notlike "*WindowsApps*") { return $cmd.Source }
    throw "No usable Python interpreter found. Expected '$venvPy' or Python 3.12+ on PATH."
}

function Test-PortInUse([int]$CheckPort) {
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $tcp.BeginConnect("127.0.0.1", $CheckPort, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(250, $false)) {
            $tcp.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $tcp.Dispose()
    }
}

$PythonExe = Find-PythonExe

if (-not (Test-Path (Join-Path $WebDist "index.html"))) {
    throw "Built Cloud UI not found at '$WebDist'. Run 'cd web; npm run build' before starting."
}
if (-not (Test-Path (Join-Path $RepoRoot "vendor\blastgraph_core-1.0.0-py3-none-any.whl"))) {
    throw "Missing pinned Core wheel under vendor\blastgraph_core-1.0.0-py3-none-any.whl."
}

if (Test-Path $PidFile) {
    try {
        $existing = Get-Content -Raw $PidFile | ConvertFrom-Json
        $proc = Get-Process -Id ([int]$existing.pid) -ErrorAction SilentlyContinue
        if ($proc) {
            if ($ForceRestart) {
                Stop-Process -Id $proc.Id -Force
                Start-Sleep -Milliseconds 400
                Remove-Item -Force $PidFile -ErrorAction SilentlyContinue
            } elseif (Test-PortInUse ([int]$existing.port)) {
                $existingUrl = "http://127.0.0.1:$($existing.port)/"
                Write-Output "BlastGraph Cloud (Mode 1 Offline) is already running (PID $($proc.Id)) at $existingUrl"
                if (-not $NoBrowser) { Start-Process $existingUrl }
                exit 0
            }
        } else {
            Remove-Item -Force $PidFile -ErrorAction SilentlyContinue
        }
    } catch {
        Remove-Item -Force $PidFile -ErrorAction SilentlyContinue
    }
}

if (Test-PortInUse $Port) {
    throw "Port 127.0.0.1:$Port is already in use by another process. Stop that process or pass -Port <alternate-port>."
}

New-Item -ItemType Directory -Force -Path $ResolvedDataDir | Out-Null
$StdOutLog = Join-Path $ResolvedDataDir "cloud-server.out.log"
$StdErrLog = Join-Path $ResolvedDataDir "cloud-server.err.log"

$cliArgs = @(
    "-m", "blastgraph_cloud.cli",
    "--mode", "OFFLINE",
    "serve",
    "--host", "127.0.0.1",
    "--port", "$Port",
    "--data-dir", $ResolvedDataDir,
    "--web-dist", $WebDist
)
if ($RequireAuth) {
    $cliArgs += "--require-auth"
}

$SrcDir = Join-Path $RepoRoot "src"
$PrevPythonPath = $env:PYTHONPATH
if (Test-Path (Join-Path $SrcDir "blastgraph_cloud")) {
    $env:PYTHONPATH = if ($PrevPythonPath) { "$SrcDir;$PrevPythonPath" } else { $SrcDir }
}

$proc = Start-Process -FilePath $PythonExe `
    -ArgumentList $cliArgs `
    -WorkingDirectory $RepoRoot `
    -RedirectStandardOutput $StdOutLog `
    -RedirectStandardError $StdErrLog `
    -WindowStyle Hidden `
    -PassThru

$env:PYTHONPATH = $PrevPythonPath

$baseUrl = "http://127.0.0.1:$Port"
$healthJson = $null
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    if ($proc.HasExited) {
        $errText = if (Test-Path $StdErrLog) { Get-Content -Raw $StdErrLog } else { "" }
        throw "BlastGraph Cloud server exited prematurely (code $($proc.ExitCode)).`n$errText"
    }
    try {
        $resp = Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/api/health" -TimeoutSec 2
        if ($resp.StatusCode -eq 200) {
            $healthJson = $resp.Content | ConvertFrom-Json
            break
        }
    } catch {
        # Wait for server bind
    }
}

if (-not $healthJson -or $healthJson.mode -ne "OFFLINE") {
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    throw "Timed out waiting for BlastGraph Cloud /api/health readiness at $baseUrl."
}

$stateObj = [ordered]@{
    service      = "blastgraph-cloud-offline"
    pid          = $proc.Id
    port         = $Port
    url          = "$baseUrl/"
    data_dir     = $ResolvedDataDir
    require_auth = [bool]$RequireAuth
    core_version = $healthJson.core_version
    started_at   = (Get-Date).ToUniversalTime().ToString("o")
}
$stateObj | ConvertTo-Json | Set-Content -Encoding UTF8 $PidFile

Write-Output "BlastGraph Cloud (Mode 1 Offline | Core v$($healthJson.core_version)) running at $baseUrl/ (PID $($proc.Id))"
Write-Output "SQLite + Artifact Store: $ResolvedDataDir"
Write-Output "Run '.\Stop-BlastGraph.ps1' to stop safely."

if (-not $NoBrowser) {
    Start-Process "$baseUrl/"
}
