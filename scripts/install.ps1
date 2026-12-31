# SENTINEL cross-device installer (Windows PowerShell)
# Configures hosts file entry for `sentinel` and starts Docker Compose.

param(
    [switch]$HostsOnly,
    [switch]$SkipHosts
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

function Register-SentinelHost {
    $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    $content = Get-Content -Path $hostsPath -ErrorAction SilentlyContinue
    $already = $content | Where-Object { $_ -match '^\s*(127\.0\.0\.1|::1)\s+.*\bsentinel\b' }
    if ($already) {
        Write-Host "[OK] Hostname 'sentinel' is already registered in hosts file." -ForegroundColor Green
        return
    }

    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Warning "Administrator rights are required to edit $hostsPath. Re-run PowerShell as Administrator, or use http://sentinel.localhost:8501 directly."
        return
    }

    Add-Content -Path $hostsPath -Value "`r`n127.0.0.1`tsentinel`r`n::1`tsentinel"
    ipconfig /flushdns | Out-Null
    Write-Host "[OK] Registered 'sentinel' -> 127.0.0.1 / ::1 and flushed DNS cache." -ForegroundColor Green
}

if (-not $SkipHosts) {
    Register-SentinelHost
}

if ($HostsOnly) {
    exit 0
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker CLI not found. Install Docker Desktop first."
    exit 1
}

Write-Host "[*] Building and starting SENTINEL containers..."
docker compose up -d --build

Write-Host ""
Write-Host "SENTINEL is running:"
Write-Host "  -> Web Console : http://sentinel:8501"
Write-Host "  -> Zero-Config : http://sentinel.localhost:8501"
Write-Host "  -> API Swagger : http://sentinel:8000/docs"
