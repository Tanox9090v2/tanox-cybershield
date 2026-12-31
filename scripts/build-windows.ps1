param([string]$OutputDir = 'dist/QA-Windows-x64', [switch]$SkipChecksums)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
$previous = $env:CYBERSHIELD_PAYLOAD_ZIP
try {
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    $release = Join-Path $target 'release'
    cargo build --locked --release -p cybershield-service -p cybershield-ui
    if ($LASTEXITCODE) { throw 'Service or UI build failed' }
    $output = New-Item -ItemType Directory -Force -Path $OutputDir
    $portable = Join-Path $output.FullName 'TanoxCyberShield-Windows-x64-Portable.zip'
    $setup = Join-Path $output.FullName 'TanoxCyberShield-Setup-Windows-x64.exe'
    python scripts/package-windows.py $release $output.FullName
    if ($LASTEXITCODE) { throw 'Failed to package rules and executables' }
    $env:CYBERSHIELD_PAYLOAD_ZIP = Join-Path (Resolve-Path $target).Path 'payload.zip'
    cargo build --locked --release -p cybershield-installer
    if ($LASTEXITCODE) { throw 'Setup build failed' }
    & .\tests\check-windows-runtime.ps1 -ReleaseDir $release
    Copy-Item (Join-Path $release 'TanoxCyberShield-Setup.exe') $setup -Force
    if (!$SkipChecksums) {
        Get-FileHash -LiteralPath $setup,$portable | ForEach-Object {
            "$($_.Hash.ToLowerInvariant())  $(Split-Path $_.Path -Leaf)"
        } | Set-Content (Join-Path $output.FullName 'SHA256SUMS.txt') -Encoding ascii
    }
} finally {
    $env:CYBERSHIELD_PAYLOAD_ZIP = $previous
    Pop-Location
}
