#Requires -Version 7.0
param([Parameter(Mandatory)][string]$Version)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

# 1. Probe release executable across BOTH workspace-root target/ and crate-local target/
$binaryCandidates = @(
  "target/release/onigiri.exe",
  "target/x86_64-pc-windows-msvc/release/onigiri.exe",
  "apps/desktop/src-tauri/target/release/onigiri.exe",
  "apps/desktop/src-tauri/target/x86_64-pc-windows-msvc/release/onigiri.exe"
)
$binaryPath = $binaryCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $binaryPath) {
  throw "Release binary onigiri.exe not found in candidates: $($binaryCandidates -join ', ')"
}
Write-Host "Resolved release binary: $binaryPath"

# 2. Probe Tauri v2 NSIS installer across BOTH workspace-root and crate-local bundle dirs
$nsisDirs = @(
  "target/release/bundle/nsis",
  "target/x86_64-pc-windows-msvc/release/bundle/nsis",
  "apps/desktop/src-tauri/target/release/bundle/nsis",
  "apps/desktop/src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis"
)
$nsisFile = $null
foreach ($dir in $nsisDirs) {
  if (Test-Path -LiteralPath $dir -PathType Container) {
    $nsisFile = Get-ChildItem -LiteralPath $dir -Filter "*-setup.exe" -File |
      Sort-Object LastWriteTimeUtc -Descending |
      Select-Object -First 1
    if ($nsisFile) { break }
  }
}
if (-not $nsisFile) {
  throw "NSIS setup installer (*-setup.exe) not found in candidates: $($nsisDirs -join ', ')"
}
Write-Host "Resolved NSIS installer: $($nsisFile.FullName)"

# 3. Stage canonical spaceless NSIS filename and package deterministic Portable ZIP + SHA256SUMS.txt
$outDir = "dist-release"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$canonicalSetupName = "onigiri-$($Version)-windows-x64-setup.exe"
$canonicalSetupPath = Join-Path $outDir $canonicalSetupName
Copy-Item -LiteralPath $nsisFile.FullName -Destination $canonicalSetupPath -Force

$mcpCandidates = @(
  "target/release/onigiri-mcp.exe",
  "target/x86_64-pc-windows-msvc/release/onigiri-mcp.exe"
)
$mcpBinaryPath = $mcpCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $mcpBinaryPath) {
  throw "Release sidecar onigiri-mcp.exe not found in candidates: $($mcpCandidates -join ', ')"
}

& ./scripts/package-windows-portable.ps1 `
  -BinaryPath $binaryPath `
  -McpBinaryPath $mcpBinaryPath `
  -Version $Version `
  -OutputDir $outDir `
  -NsisInstallerPath $canonicalSetupPath
