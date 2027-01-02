# Go-Share verified installer for Windows (PowerShell 5.1+ and PowerShell 7+).
#
# Usage:
#   irm https://go-share.sambitchakraborty.com/install.ps1 | iex
#   # or directly from GitHub:
#   irm https://raw.githubusercontent.com/Sambit003/go-share/main/scripts/install.ps1 | iex
#
# Optional environment variables / parameters:
#   GOSHARE_VERSION       Specific release tag (e.g. v0.4.0). Defaults to latest release.
#   GOSHARE_INSTALL_DIR   Destination directory (default: $env:LOCALAPPDATA\go-share\bin).
#   GOSHARE_REPO          GitHub owner/repo (default: Sambit003/go-share).
#   GOSHARE_TRUST_CA      Set to 1 to run `go-share trust-ca` automatically, 0 to skip prompt.
#   GOSHARE_API_BASE      Override GitHub API base URL (HTTPS required unless loopback).
#   GOSHARE_DOWNLOAD_BASE Override release download base URL (HTTPS required unless loopback).

[CmdletBinding()]
param(
    [string]$Version = $env:GOSHARE_VERSION,
    [string]$InstallDir = $env:GOSHARE_INSTALL_DIR,
    [string]$Repo = $(if ($env:GOSHARE_REPO) { $env:GOSHARE_REPO } else { "Sambit003/go-share" }),
    [string]$ApiBase = $(if ($env:GOSHARE_API_BASE) { $env:GOSHARE_API_BASE } else { "https://api.github.com" }),
    [string]$DownloadBase = $(if ($env:GOSHARE_DOWNLOAD_BASE) { $env:GOSHARE_DOWNLOAD_BASE } else { "https://github.com" }),
    [switch]$TrustCA,
    [switch]$NoPathUpdate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Ensure TLS 1.2+ on Windows PowerShell 5.1
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # PowerShell 7+ manages TLS automatically
}

function Test-SafeUrl {
    param([Parameter(Mandatory = $true)][string]$Url)

    $uri = [System.Uri]$Url
    if ($uri.Scheme -eq "https") {
        return
    }
    if ($uri.Scheme -eq "http" -and ($uri.Host -eq "localhost" -or $uri.Host -eq "127.0.0.1" -or $uri.Host -eq "::1")) {
        return
    }
    throw "Refusing insecure non-HTTPS URL: $Url"
}

function Test-SafeRepo {
    param([Parameter(Mandatory = $true)][string]$RepoSlug)

    if ([string]::IsNullOrWhiteSpace($RepoSlug) -or $RepoSlug.Contains("..") -or $RepoSlug -cnotmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\z') {
        throw "Invalid GOSHARE_REPO format (expected owner/repo): $RepoSlug"
    }
    $parts = $RepoSlug -split '/', 2
    if ($parts[0] -eq '.' -or $parts[1] -eq '.') {
        throw "Invalid GOSHARE_REPO format (expected owner/repo): $RepoSlug"
    }
}

function Get-GoShareArch {
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
        switch ($osArch) {
            "x64"   { return "amd64" }
            "arm64" { return "arm64" }
        }
    } catch {
        # Fallback for older Windows PowerShell / .NET Framework
    }

    $procArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch ($procArch.ToUpperInvariant()) {
        "AMD64" { return "amd64" }
        "ARM64" { return "arm64" }
        default { throw "Unsupported Windows architecture '$procArch' (supported: amd64, arm64)." }
    }
}

function Resolve-GoShareVersion {
    param(
        [string]$RequestedVersion,
        [string]$ApiBaseUrl,
        [string]$RepoSlug
    )

    if (-not [string]::IsNullOrWhiteSpace($RequestedVersion)) {
        $v = $RequestedVersion.Trim()
        if (-not $v.StartsWith("v")) {
            $v = "v$v"
        }
        if ($v -notmatch '^[A-Za-z0-9._+-]+$' -or $v.Contains("..")) {
            throw "Invalid version string: $v"
        }
        return $v
    }

    $apiUrl = "$($ApiBaseUrl.TrimEnd('/'))/repos/$RepoSlug/releases/latest"
    Test-SafeUrl -Url $apiUrl
    Write-Host "Querying latest release for $RepoSlug..."

    $headers = @{
        "User-Agent" = "go-share-installer"
        "Accept"     = "application/vnd.github+json"
    }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -UseBasicParsing
    if (-not $release.tag_name) {
        throw "Could not determine latest release tag from $apiUrl. Set GOSHARE_VERSION=vX.Y.Z explicitly."
    }
    $tag = [string]$release.tag_name
    if ($tag -notmatch '^[A-Za-z0-9._+-]+$' -or $tag.Contains("..")) {
        throw "Unexpected release tag format: $tag"
    }
    return $tag
}

function Get-ExpectedDigest {
    param(
        [Parameter(Mandatory = $true)][string]$SumsPath,
        [Parameter(Mandatory = $true)][string]$AssetName,
        [Parameter(Mandatory = $true)][string]$AlgorithmLabel,
        [Parameter(Mandatory = $true)][int]$ExpectedLength,
        [Parameter(Mandatory = $true)][string]$SumsFileName
    )

    $digestPattern = "^[0-9a-f]{$ExpectedLength}\z"
    foreach ($rawLine in (Get-Content -Path $SumsPath)) {
        if ([string]::IsNullOrWhiteSpace($rawLine)) {
            continue
        }
        $line = $rawLine.Trim()
        $parts = $line -split '\s+', 2
        if ($parts.Length -lt 2) {
            continue
        }
        $digest = $parts[0].Trim().ToLowerInvariant()
        $name = $parts[1].Trim().TrimStart('*')
        $baseName = [System.IO.Path]::GetFileName($name.Replace('\', '/'))
        if ($baseName -eq $AssetName) {
            if ($digest -cnotmatch $digestPattern) {
                throw "Invalid $AlgorithmLabel digest in $SumsFileName for ${AssetName}: $digest"
            }
            return $digest
        }
    }
    throw "$SumsFileName does not contain an entry for '$AssetName'; aborting unverified install."
}

function Add-ToUserPathIdempotent {
    param([Parameter(Mandatory = $true)][string]$Directory)

    $normalizedTarget = $Directory.Trim().TrimEnd('\')
    $currentUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($currentUserPath)) {
        $entries = @($currentUserPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }

    $alreadyPresent = $false
    foreach ($entry in $entries) {
        if ($entry.Trim().TrimEnd('\') -ieq $normalizedTarget) {
            $alreadyPresent = $true
            break
        }
    }

    if (-not $alreadyPresent) {
        $newUserPath = (@($entries) + @($Directory)) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
        Write-Host "Added '$Directory' to your User PATH."
    } else {
        Write-Host "'$Directory' is already on your User PATH."
    }

    # Ensure current PowerShell session sees go-share immediately
    $sessionEntries = @($env:Path -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $inSession = $false
    foreach ($entry in $sessionEntries) {
        if ($entry.Trim().TrimEnd('\') -ieq $normalizedTarget) {
            $inSession = $true
            break
        }
    }
    if (-not $inSession) {
        $env:Path = "$Directory;$env:Path"
    }
}

Test-SafeRepo -RepoSlug $Repo
$arch = Get-GoShareArch
$resolvedVersion = Resolve-GoShareVersion -RequestedVersion $Version -ApiBaseUrl $ApiBase -RepoSlug $Repo

$archiveName = "go-share_${resolvedVersion}_windows_${arch}.zip"
$baseReleaseUrl = "$($DownloadBase.TrimEnd('/'))/$Repo/releases/download/$resolvedVersion"
$archiveUrl = "$baseReleaseUrl/$archiveName"
$sums384Url = "$baseReleaseUrl/SHA384SUMS.txt"
$sums256Url = "$baseReleaseUrl/SHA256SUMS.txt"

Test-SafeUrl -Url $archiveUrl
Test-SafeUrl -Url $sums384Url
Test-SafeUrl -Url $sums256Url

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("go-share-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    $archivePath = Join-Path $tempDir $archiveName
    $sums384Path = Join-Path $tempDir "SHA384SUMS.txt"
    $sums256Path = Join-Path $tempDir "SHA256SUMS.txt"
    $extractDir = Join-Path $tempDir "extract"
    $downloadHeaders = @{ "User-Agent" = "go-share-installer" }

    Write-Host "Installing Go-Share $resolvedVersion (windows/$arch)..."
    Write-Host "Downloading $archiveName..."
    Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -Headers $downloadHeaders -UseBasicParsing

    $downloaded384 = $false
    Write-Host "Downloading SHA384SUMS.txt..."
    try {
        Invoke-WebRequest -Uri $sums384Url -OutFile $sums384Path -Headers $downloadHeaders -UseBasicParsing
        $downloaded384 = $true
    } catch {
        if (Test-Path -LiteralPath $sums384Path) {
            Remove-Item -LiteralPath $sums384Path -Force -ErrorAction SilentlyContinue
        }
        Write-Warning "SHA384SUMS.txt unavailable for $resolvedVersion ($($_.Exception.Message)); falling back to SHA256SUMS.txt."
    }

    if ($downloaded384) {
        $expectedHash = Get-ExpectedDigest -SumsPath $sums384Path -AssetName $archiveName -AlgorithmLabel "SHA-384" -ExpectedLength 96 -SumsFileName "SHA384SUMS.txt"
        $actualHash = (Get-FileHash -Path $archivePath -Algorithm SHA384).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-384 checksum verification FAILED for ${archiveName}!`n  expected: $expectedHash`n  actual:   $actualHash"
        }
        Write-Host "SHA-384 verified: $actualHash"
    } else {
        Write-Host "Downloading SHA256SUMS.txt..."
        Invoke-WebRequest -Uri $sums256Url -OutFile $sums256Path -Headers $downloadHeaders -UseBasicParsing

        $expectedHash = Get-ExpectedDigest -SumsPath $sums256Path -AssetName $archiveName -AlgorithmLabel "SHA-256" -ExpectedLength 64 -SumsFileName "SHA256SUMS.txt"
        $actualHash = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 checksum verification FAILED for ${archiveName}!`n  expected: $expectedHash`n  actual:   $actualHash"
        }
        Write-Host "SHA-256 verified: $actualHash"
    }

    Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

    $expectedBin = Join-Path (Join-Path $extractDir "go-share_${resolvedVersion}_windows_${arch}") "go-share.exe"
    if (Test-Path -LiteralPath $expectedBin) {
        $binSrc = $expectedBin
    } else {
        $found = Get-ChildItem -Path $extractDir -Filter "go-share.exe" -File -Recurse | Select-Object -First 1
        if (-not $found) {
            throw "Extracted archive '$archiveName' did not contain go-share.exe."
        }
        $binSrc = $found.FullName
    }

    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        if (-not $env:LOCALAPPDATA) {
            throw "LOCALAPPDATA is not set; specify -InstallDir or GOSHARE_INSTALL_DIR explicitly."
        }
        $InstallDir = Join-Path $env:LOCALAPPDATA "go-share\bin"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $targetExe = Join-Path $InstallDir "go-share.exe"
    $stagedExe = Join-Path $InstallDir (".go-share.install." + [System.Guid]::NewGuid().ToString("N") + ".exe")

    Copy-Item -LiteralPath $binSrc -Destination $stagedExe -Force
    Move-Item -LiteralPath $stagedExe -Destination $targetExe -Force

    if (-not $NoPathUpdate) {
        Add-ToUserPathIdempotent -Directory $InstallDir
    }

    Write-Host ""
    Write-Host "Installed go-share to: $targetExe"
    try {
        $verOut = & $targetExe version 2>$null
        if ($LASTEXITCODE -eq 0 -and $verOut) {
            Write-Host "Version: $verOut"
        }
    } catch {
        # Non-fatal if binary execution is blocked by policy before SmartScreen approval
    }

    $shouldTrust = $false
    if ($TrustCA -or $env:GOSHARE_TRUST_CA -eq "1") {
        $shouldTrust = $true
    } elseif ($env:GOSHARE_TRUST_CA -ne "0" -and -not $env:CI -and [Environment]::UserInteractive) {
        try {
            if (-not [Console]::IsInputRedirected) {
                $reply = Read-Host "Trust the local Go-Share Root CA in your Current User certificate store now? [y/N]"
                if ($reply -match '^(y|yes)$') {
                    $shouldTrust = $true
                }
            }
        } catch {
            $shouldTrust = $false
        }
    }

    if ($shouldTrust) {
        $defaultCfg = if ($env:APPDATA) { Join-Path $env:APPDATA "go-share\go-share.env" } else { "" }
        if ($defaultCfg -and -not (Test-Path -LiteralPath $defaultCfg)) {
            Write-Host "Initializing default Go-Share configuration..."
            try { & $targetExe init --non-interactive *> $null } catch { }
        }
        Write-Host "Running go-share trust-ca..."
        try {
            & $targetExe trust-ca
        } catch {
            Write-Warning "go-share trust-ca did not complete; run it later with: go-share trust-ca"
        }
    }

    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  Guided first-time setup:        go-share setup"
    Write-Host "  Start in background + QR:       go-share start"
    Write-Host "  Check status or updates:        go-share status  |  go-share update"
} finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
