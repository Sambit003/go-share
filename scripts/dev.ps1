#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Starts Go-Share full-stack hot-reload development (Go API on :8080 + Next.js HMR on :3000).
#>
param(
    [string]$Config = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

if (-not (Test-Path "web\node_modules")) {
    Write-Host "Installing web dependencies..." -ForegroundColor Cyan
    Push-Location web
    npm ci --no-audit --no-fund
    Pop-Location
}

$goArgs = @("run", "./cmd/server", "serve", "--auto-init")
if ($Config -ne "") {
    $goArgs += @("--config", $Config)
}

Write-Host "Starting Go-Share API (http://127.0.0.1:8080) and Next.js HMR (http://127.0.0.1:3000)..." -ForegroundColor Green
Write-Host "Press Ctrl+C to stop both processes." -ForegroundColor DarkGray

$apiProc = Start-Process -FilePath "go" -ArgumentList $goArgs -WorkingDirectory $RepoRoot -NoNewWindow -PassThru
try {
    Push-Location (Join-Path $RepoRoot "web")
    $env:GOSHARE_API_URL = "http://127.0.0.1:8080"
    npm run dev
} finally {
    Pop-Location -ErrorAction SilentlyContinue
    if ($apiProc -and -not $apiProc.HasExited) {
        Write-Host "`nStopping Go-Share API (PID $($apiProc.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue
    }
}
