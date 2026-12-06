<#
.SYNOPSIS
  Installs Go-Share as a background startup task on Windows and opens Private-network firewall ports.

.DESCRIPTION
  Configures Go-Share with zero-config --auto-init in the specified DataDir, registers a
  Windows Scheduled Task running at system startup, and adds Windows Defender Firewall rules
  scoped strictly to the Private network profile (LAN TCP 8080/8443 and mDNS UDP 5353).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\deploy\windows\install-service.ps1 -BinaryPath C:\Tools\go-share.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinaryPath = (Join-Path $PSScriptRoot "..\..\bin\go-share.exe"),

    [Parameter(Mandatory = $false)]
    [string]$DataDir = "$env:ProgramData\go-share",

    [Parameter(Mandatory = $false)]
    [int]$Port = 8080,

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

$ResolvedBin = (Resolve-Path $BinaryPath).Path
$ConfigPath = Join-Path $DataDir "go-share.env"
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Initialize configuration if missing
if (-not (Test-Path $ConfigPath)) {
    & $ResolvedBin init --non-interactive --config $ConfigPath --data-dir $DataDir --http-addr ":$Port"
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
Remove-NetFirewallRule -DisplayName "Go-Share LAN HTTP/HTTPS" -ErrorAction SilentlyContinue
New-NetFirewallRule `
    -DisplayName "Go-Share LAN HTTP/HTTPS" `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort @($Port, 8443) `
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
Write-Host "Go-Share installed and started (config: $ConfigPath, data: $DataDir)."
Write-Host "Verify health: & `"$ResolvedBin`" doctor --config `"$ConfigPath`""
