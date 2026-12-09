<#
.SYNOPSIS
    Safely stops the running BlastGraph Cloud Mode 1 Offline server.
#>
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path $PSScriptRoot).Path
$PidFile = Join-Path $RepoRoot ".blastgraph-cloud.pid"

if (-not (Test-Path $PidFile)) {
    Write-Output "BlastGraph Cloud server is not running (no .blastgraph-cloud.pid found)."
    exit 0
}

$state = Get-Content -Raw $PidFile | ConvertFrom-Json
$targetPid = [int]$state.pid
$proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue

if ($proc) {
    Stop-Process -Id $targetPid -Force
    $proc.WaitForExit(3000) | Out-Null
    Write-Output "Stopped BlastGraph Cloud (PID $targetPid, port $($state.port))."
} else {
    Write-Output "Cleaned up stale PID file for PID $targetPid (process already exited)."
}

Remove-Item -Force $PidFile -ErrorAction SilentlyContinue
