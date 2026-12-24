<#
.SYNOPSIS
  Installs Go-Share as a background startup task on Windows and opens Private-network firewall ports.

.DESCRIPTION
  Configures Go-Share with HTTPS-first TLS_MODE=auto on :8443 (with HTTP_REDIRECT_ADDR=:8080
  for /trust mobile CA onboarding) in the specified DataDir, registers a Windows Scheduled Task
  running at system startup, and adds Windows Defender Firewall rules scoped strictly to the
  Private network profile (LAN TCP 8080/8443 and mDNS UDP 5353).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-service.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-service.ps1 -BinaryPath C:\Tools\go-share.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinaryPath = "",

    [Parameter(Mandatory = $false)]
    [string]$DataDir = "$env:ProgramData\go-share",

    [Parameter(Mandatory = $false)]
    [int]$Port = 8443,

    [Parameter(Mandatory = $false)]
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$TaskName = "Go-Share LAN Server"

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName "Go-Share LAN HTTP/HTTPS" -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName "Go-Share LAN mDNS" -ErrorAction SilentlyContinue
    Write-Host "Removed scheduled task '$TaskName' and firewall rules."
    exit 0
}

function Resolve-GoShareBinary {
    param([string]$RequestedPath)

    if (-not [string]::IsNullOrWhiteSpace($RequestedPath)) {
        if (-not (Test-Path -LiteralPath $RequestedPath)) {
            throw "Go-Share binary not found at '$RequestedPath'."
        }
        return (Resolve-Path -LiteralPath $RequestedPath).Path
    }

    $cmd = Get-Command go-share -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source)) {
        return (Resolve-Path -LiteralPath $cmd.Source).Path
    }

    $localBin = Join-Path $PSScriptRoot "..\..\bin\go-share.exe"
    if (Test-Path -LiteralPath $localBin) {
        return (Resolve-Path -LiteralPath $localBin).Path
    }

    throw "Could not locate go-share.exe via PATH (Get-Command go-share) or at '$localBin'. Pass -BinaryPath <path-to-go-share.exe>."
}

$ResolvedBin = Resolve-GoShareBinary -RequestedPath $BinaryPath
$ConfigPath = Join-Path $DataDir "go-share.env"
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Initialize HTTPS-first configuration if missing (TLS_MODE=auto on :$Port + HTTP_REDIRECT_ADDR=:8080)
if (-not (Test-Path -LiteralPath $ConfigPath)) {
    & $ResolvedBin init --non-interactive --config $ConfigPath --data-dir $DataDir --http-addr ":$Port"
    if ($LASTEXITCODE -ne 0) {
        throw "go-share init failed with exit code $LASTEXITCODE"
    }
    $envLines = Get-Content -LiteralPath $ConfigPath -ErrorAction SilentlyContinue
    if (-not ($envLines -match '^TLS_MODE=')) {
        Add-Content -LiteralPath $ConfigPath -Value "TLS_MODE=auto"
    }
    if ($Port -ne 8080 -and -not ($envLines -match '^HTTP_REDIRECT_ADDR=')) {
        Add-Content -LiteralPath $ConfigPath -Value "HTTP_REDIRECT_ADDR=:8080"
    }
}

$Action = New-ScheduledTaskAction `
    -Execute $ResolvedBin `
    -Argument "serve --config `"$ConfigPath`" --data-dir `"$DataDir`"" `
    -WorkingDirectory $DataDir

$Trigger = New-ScheduledTaskTrigger -AtStartup
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit (New-TimeSpan -Days 0)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -User "NT AUTHORITY\LOCAL SERVICE" `
    -Force | Out-Null

# Open Private-profile LAN firewall rules (never Public!)
# Always keep TCP 8080 open alongside $Port for HTTP->HTTPS redirect and /trust mobile CA onboarding.
$FirewallPorts = if ($Port -eq 8080) { @(8080) } else { @(8080, $Port) }
Remove-NetFirewallRule -DisplayName "Go-Share LAN HTTP/HTTPS" -ErrorAction SilentlyContinue
New-NetFirewallRule `
    -DisplayName "Go-Share LAN HTTP/HTTPS" `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $FirewallPorts `
    -Profile Private | Out-Null

Remove-NetFirewallRule -DisplayName "Go-Share LAN mDNS" -ErrorAction SilentlyContinue
New-NetFirewallRule `
    -DisplayName "Go-Share LAN mDNS" `
    -Direction Inbound `
    -Action Allow `
    -Protocol UDP `
    -LocalPort 5353 `
    -Profile Private | Out-Null

Start-ScheduledTask -TaskName $TaskName
Write-Host "Go-Share installed and started (HTTPS :$Port, HTTP redirect :8080, config: $ConfigPath, data: $DataDir)."
Write-Host "Verify health: & `"$ResolvedBin`" doctor --config `"$ConfigPath`""
