#Requires -Version 5.1
<#
.SYNOPSIS
    Tanox CyberShield — Installateur rapide Windows 10/11 (x64) avec vérification SHA-256.
.DESCRIPTION
    Télécharge l'installateur officiel depuis GitHub Releases, vérifie son empreinte SHA-256
    contre SHA256SUMS.txt, puis lance TanoxCyberShield-Setup-Windows-x64.exe.
#>
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "Tanox9090v2/tanox-cybershield"
$Version = if ($env:TANOX_VERSION) { $env:TANOX_VERSION } else { "latest" }
$Asset = "TanoxCyberShield-Setup-Windows-x64.exe"

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path $env:TEMP ("tanox_install_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ExePath = Join-Path $TmpDir $Asset
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "=== Tanox CyberShield — Telechargement Windows 10/11 (x64) ===" -ForegroundColor Cyan
    Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ExePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $ExpectedHash = $null
    foreach ($line in Get-Content $SumsPath) {
        if ($line -match "^\s*([a-fA-F0-9]{64})\s+(.+?)\s*$") {
            if ($Matches[2].Trim() -eq $Asset) {
                $ExpectedHash = $Matches[1].ToLower()
                break
            }
        }
    }

    if (-not $ExpectedHash) {
        throw "Empreinte SHA-256 introuvable pour $Asset dans SHA256SUMS.txt"
    }

    $ActualHash = (Get-FileHash -Path $ExePath -Algorithm SHA256).Hash.ToLower()
    if ($ActualHash -ne $ExpectedHash) {
        throw "ERREUR CRITIQUE : empreinte SHA-256 invalide (attendu $ExpectedHash, obtenu $ActualHash)"
    }

    Write-Host "[OK] Empreinte SHA-256 verifiee : $ActualHash" -ForegroundColor Green
    Write-Host "Lancement de l'installateur..." -ForegroundColor Cyan
    $Setup = Start-Process -FilePath $ExePath -Verb RunAs -Wait -PassThru
    if ($Setup.ExitCode -ne 0) {
        throw "Echec de l'installation de Tanox CyberShield (code $($Setup.ExitCode))."
    }
    Write-Host "[OK] Installation terminee." -ForegroundColor Green
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
