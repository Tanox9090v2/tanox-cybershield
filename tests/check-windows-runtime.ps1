# Check PE imports, not arbitrary DLL names embedded in antivirus rules or strings.
param([string]$ReleaseDir = 'target/release')
$ErrorActionPreference = 'Stop'
$vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'MSVC build tools required' }
$dump = Get-ChildItem "$vs\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe" | Sort-Object FullName -Descending | Select-Object -First 1
if (!$dump) { throw 'dumpbin.exe missing' }
foreach ($name in 'TanoxCyberShield-Setup.exe','tanox-cybershield-svc.exe','TanoxCyberShield.exe') {
    $file = Join-Path $ReleaseDir $name
    $deps = & $dump.FullName /nologo /dependents $file
    if ($LASTEXITCODE) { throw "Cannot inspect $file" }
    $runtime = $deps | Where-Object { $_ -match '^\s*(VCRUNTIME|MSVCP|CONCRT|VCOMP)\d+[\w]*\.dll\s*$' }
    if ($runtime) { throw "$file requires VC++ runtime $runtime" }
    Write-Output "Standalone CRT check passed for $name"
}
