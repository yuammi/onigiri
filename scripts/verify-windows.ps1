#Requires -Version 7.0
param([Parameter(Mandatory)][string]$Version)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$outDir = "dist-release"
$setupName = "onigiri-$($Version)-windows-x64-setup.exe"
$portableName = "onigiri-$($Version)-windows-x64-portable.zip"
$setupPath = Join-Path $outDir $setupName
$portablePath = Join-Path $outDir $portableName
$sumsPath = Join-Path $outDir "SHA256SUMS.txt"

foreach ($required in @($setupPath, $portablePath, $sumsPath)) {
  if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
    throw "Missing required release artifact: $required"
  }
  if ((Get-Item -LiteralPath $required).Length -le 0) {
    throw "Release artifact is empty: $required"
  }
}

# Verify Portable ZIP has exact 6 forward-slash entries, zero traversal, and readable entry/deflate streams (archive integrity pinned by SHA256SUMS.txt below)
$zip = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $portablePath).Path)
try {
  $entries = @($zip.Entries)
  $entryNames = @($entries | ForEach-Object { $_.FullName })
  $entryListText = $entryNames -join "`n"
  Write-Host "Portable ZIP entries:`n$entryListText"

  if ($entries.Count -ne 6) {
    throw "Portable ZIP expected exactly 6 entries, found $($entries.Count): $($entryNames -join ', ')"
  }

  $entryLengths = [System.Collections.Generic.Dictionary[string, int64]]::new([System.StringComparer]::Ordinal)
  foreach ($entry in $entries) {
    $name = $entry.FullName
    if ($name.Contains('\') -or $name.Contains('..') -or $name.StartsWith('/')) {
      throw "Unsafe or non-POSIX Portable ZIP entry name: '$name'"
    }
    if ($entryLengths.ContainsKey($name)) {
      throw "Duplicate Portable ZIP entry name: '$name'"
    }
    $entryStream = $entry.Open()
    try {
      $entryStream.CopyTo([System.IO.Stream]::Null)
    } finally {
      $entryStream.Dispose()
    }
    $entryLengths[$name] = [int64]$entry.Length
  }

  foreach ($expectedEntry in @('onigiri.exe', 'onigiri-mcp.exe', 'portable.flag', 'data/', 'LICENSE', 'THIRD_PARTY_NOTICES.txt')) {
    if (-not $entryLengths.ContainsKey($expectedEntry)) {
      throw "Portable ZIP missing required entry: '$expectedEntry'"
    }
  }

  foreach ($notice in @('LICENSE', 'THIRD_PARTY_NOTICES.txt')) {
    if ($entryLengths[$notice] -le 0 -or $entryLengths[$notice] -ne (Get-Item -LiteralPath $notice).Length) {
      throw "Portable ZIP notice mismatch: $notice"
    }
  }
  if ($entryLengths['onigiri.exe'] -le 0) {
    throw "Portable ZIP entry 'onigiri.exe' must be non-empty"
  }
  if ($entryLengths['onigiri-mcp.exe'] -le 0) {
    throw "Portable ZIP entry 'onigiri-mcp.exe' must be non-empty"
  }
  if ($entryLengths['portable.flag'] -ne 0) {
    throw "Portable ZIP entry 'portable.flag' must be 0 bytes (found $($entryLengths['portable.flag']))"
  }
  if ($entryLengths['data/'] -ne 0) {
    throw "Portable ZIP entry 'data/' must be 0 bytes (found $($entryLengths['data/']))"
  }
} finally {
  $zip.Dispose()
}

# Verify SHA256SUMS.txt is UTF-8 without BOM, pure LF endings, and covers EXACTLY NSIS .exe and Portable .zip
$rawBytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $sumsPath).Path)
if ($rawBytes.Length -eq 0) {
  throw "SHA256SUMS.txt is empty"
}
if ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq [byte]0xEF -and $rawBytes[1] -eq [byte]0xBB -and $rawBytes[2] -eq [byte]0xBF) {
  throw "SHA256SUMS.txt must not contain a UTF-8 BOM"
}
if ($rawBytes -contains [byte]0x0D) {
  throw "SHA256SUMS.txt must use LF line endings (CR byte found)"
}
if ($rawBytes[$rawBytes.Length - 1] -ne [byte]0x0A) {
  throw "SHA256SUMS.txt must end with a trailing LF newline"
}

$sumsText = [System.Text.Encoding]::UTF8.GetString($rawBytes)
$lines = @($sumsText.Substring(0, $sumsText.Length - 1).Split("`n"))
if ($lines.Count -ne 2) {
  throw "SHA256SUMS.txt must contain exactly 2 entries (found $($lines.Count))"
}

$expectedFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
[void]$expectedFiles.Add($setupName)
[void]$expectedFiles.Add($portableName)

$seen = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
foreach ($line in $lines) {
  if ($line -cnotmatch '^([0-9a-f]{64})  ([^\r\n/\\]+)\z') {
    throw "Malformed SHA256SUMS.txt line: '$line'"
  }
  $expectedHash = $Matches[1]
  $fileName = $Matches[2]
  if (-not $expectedFiles.Contains($fileName)) {
    throw "Unexpected or wrong-case entry in SHA256SUMS.txt: '$fileName'"
  }
  if ($seen.ContainsKey($fileName)) {
    throw "Duplicate entry in SHA256SUMS.txt: '$fileName'"
  }
  $artifactPath = Join-Path $outDir $fileName
  if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
    throw "SHA256SUMS.txt references missing file: '$fileName'"
  }
  $actualHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actualHash -cne $expectedHash) {
    throw "SHA-256 mismatch for '${fileName}': expected=$expectedHash actual=$actualHash"
  }
  $seen[$fileName] = $actualHash
}

foreach ($expectedFile in @($setupName, $portableName)) {
  if (-not $seen.ContainsKey($expectedFile)) {
    throw "SHA256SUMS.txt is missing required entry for '$expectedFile'"
  }
}

Write-Host "Verified SHA256SUMS.txt successfully:"
Write-Host $sumsText.TrimEnd("`n")
