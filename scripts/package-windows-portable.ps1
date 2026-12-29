#Requires -Version 5.1
<#
.SYNOPSIS
    Packages a deterministic Windows x64 Portable ZIP archive and SHA256SUMS.txt for Onigiri.

.DESCRIPTION
    Reads default branding metadata from brand.toml ([brand].product_slug and [brand].binary_name),
    stages a clean portable layout containing licensing notices, <binary_name>.exe, empty portable.flag, and empty data/
    directory, writes a deterministic POSIX forward-slash ZIP archive via System.IO.Compression.ZipArchive,
    self-verifies the archive contents, and writes UTF-8 (no BOM, LF) SHA256SUMS.txt covering the portable
    archive plus any optional NSIS installer or additional artifacts.

    Compatible with both Windows PowerShell 5.1 and PowerShell 7+ (pwsh).

.EXAMPLE
    .\scripts\package-windows-portable.ps1 -BinaryPath target\release\onigiri.exe -Version 1.0.0-beta.1 -OutputDir dist-release
    Packages the default Windows x64 Portable ZIP archive and SHA256SUMS.txt using metadata from brand.toml.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinaryPath,

    [Parameter(Mandatory = $false)]
    [string]$McpBinaryPath,

    [Parameter(Mandatory = $true)]
    [AllowEmptyString()]
    [string]$Version,

    [Parameter(Mandatory = $false)]
    [string]$OutputDir,

    [Parameter(Mandatory = $false)]
    [string]$BrandTomlPath,

    [Parameter(Mandatory = $false)]
    [Alias('NsisPath')]
    [string]$NsisInstallerPath,

    [Parameter(Mandatory = $false)]
    [string[]]$AdditionalArtifactPaths = @(),

    [Parameter(Mandatory = $false)]
    [string]$ChecksumsPath,

    [Parameter(Mandatory = $false)]
    [string]$ProductSlug,

    [Parameter(Mandatory = $false)]
    [string]$BinaryName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-FullPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$PathValue
    )

    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PathValue)
}

function Assert-SafePathSegment {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FieldName,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Value
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw ("Invalid {0}: value must not be empty or whitespace." -f $FieldName)
    }
    if ($Value -ne $Value.Trim()) {
        throw "Invalid $FieldName '$Value': must not have leading or trailing whitespace."
    }
    if ($Value -eq '.' -or $Value -eq '..' -or $Value.Contains('..') -or $Value.EndsWith('.')) {
        throw "Invalid $FieldName '$Value': relative dot segments, embedded '..', and trailing '.' are forbidden."
    }
    if ($Value -match '[/\\:<>"|?*\x00-\x1F\x7F]') {
        throw "Invalid $FieldName '$Value': contains illegal path or control characters."
    }
}

function Read-BrandMetadata {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "brand.toml not found at '$Path'."
    }

    $result = @{}
    $inBrandSection = $false
    $lines = [System.IO.File]::ReadAllLines($Path, [System.Text.Encoding]::UTF8)

    foreach ($line in $lines) {
        if ($line -match '^\s*\[brand\]\s*(#.*)?$') {
            $inBrandSection = $true
            continue
        }
        if ($line -match '^\s*\[.+\]\s*(#.*)?$') {
            $inBrandSection = $false
            continue
        }
        if (-not $inBrandSection) {
            continue
        }
        if ($line -match '^\s*(product_slug|binary_name)\s*=\s*"([^"\r\n]+)"\s*(#.*)?$') {
            $result[$Matches[1]] = $Matches[2]
        }
    }

    return $result
}

function ConvertTo-SanitizedVersion {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$RawVersion
    )

    if ([string]::IsNullOrEmpty($RawVersion)) {
        throw "Invalid Version: value must not be empty."
    }
    if ($RawVersion -cmatch '[\x00-\x1F\x7F]') {
        throw "Invalid Version: control characters (including NUL, CR, LF, DEL) are forbidden."
    }

    $trimmed = $RawVersion.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        throw "Invalid Version: value must not be empty or whitespace."
    }

    if ($trimmed -cmatch '^[vV](?=[0-9])') {
        $normalized = $trimmed.Substring(1)
    } else {
        $normalized = $trimmed
    }

    if ([string]::IsNullOrWhiteSpace($normalized)) {
        throw "Invalid Version '$RawVersion': version is empty."
    }
    if ($normalized -cmatch '[/\\:<>"|?*]') {
        throw "Invalid Version '$RawVersion': path separators and illegal filename characters are forbidden."
    }
    if ($normalized -cmatch '[^A-Za-z0-9.-]') {
        throw "Invalid Version '$RawVersion': only ASCII letters, digits, '.', and '-' are permitted ('+' build metadata and '_' are forbidden)."
    }
    if ($normalized.Contains('..') -or $normalized.Contains('--')) {
        throw "Invalid Version '$RawVersion': consecutive '..' or '--' sequences are forbidden."
    }
    if ($normalized -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?\z') {
        throw "Invalid Version '$RawVersion': must match SemVer 'MAJOR.MINOR.PATCH' or 'MAJOR.MINOR.PATCH-prerelease' (ASCII alphanumeric segments separated by '.' or '-', no '+' build metadata)."
    }

    return $normalized
}

function Assert-NonEmptyFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Label,

        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label file not found at '$Path'."
    }

    $item = Get-Item -LiteralPath $Path
    if ($item.Length -le 0) {
        throw "$Label file is empty (0 bytes): '$Path'."
    }

    return $item
}

# 1. Resolve repository root and brand metadata defaults
$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($BrandTomlPath)) {
    $resolvedBrandTomlPath = Join-Path $repoRoot 'brand.toml'
} else {
    $resolvedBrandTomlPath = Resolve-FullPath -PathValue $BrandTomlPath
}

$needBrandDefaults = [string]::IsNullOrWhiteSpace($ProductSlug) -or [string]::IsNullOrWhiteSpace($BinaryName)
$brandMeta = @{}
if ($needBrandDefaults -or (-not [string]::IsNullOrWhiteSpace($BrandTomlPath))) {
    $brandMeta = Read-BrandMetadata -Path $resolvedBrandTomlPath
}

if ([string]::IsNullOrWhiteSpace($ProductSlug)) {
    if (-not $brandMeta.ContainsKey('product_slug')) {
        throw "Missing [brand].product_slug in '$resolvedBrandTomlPath'."
    }
    $resolvedProductSlug = [string]$brandMeta['product_slug']
} else {
    $resolvedProductSlug = $ProductSlug
}

if ([string]::IsNullOrWhiteSpace($BinaryName)) {
    if (-not $brandMeta.ContainsKey('binary_name')) {
        throw "Missing [brand].binary_name in '$resolvedBrandTomlPath'."
    }
    $resolvedBinaryName = [string]$brandMeta['binary_name']
} else {
    $resolvedBinaryName = $BinaryName
}

if ($resolvedBinaryName -match '^(?i)(.+)\.exe\z') {
    $resolvedBinaryName = $Matches[1]
}

Assert-SafePathSegment -FieldName 'ProductSlug' -Value $resolvedProductSlug
Assert-SafePathSegment -FieldName 'BinaryName' -Value $resolvedBinaryName

# 2. Validate version and compute canonical output paths
$sanitizedVersion = ConvertTo-SanitizedVersion -RawVersion $Version
$exeEntryName = "{0}.exe" -f $resolvedBinaryName
$archiveFileName = "{0}-{1}-windows-x64-portable.zip" -f $resolvedProductSlug, $sanitizedVersion

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $resolvedOutputDir = Join-Path $repoRoot 'dist-release'
} else {
    $resolvedOutputDir = Resolve-FullPath -PathValue $OutputDir
}

if ([string]::IsNullOrWhiteSpace($BinaryPath)) {
    $targetDir = Join-Path $repoRoot 'target'
    $releaseDir = Join-Path $targetDir 'release'
    $resolvedBinaryPath = Join-Path $releaseDir $exeEntryName
} else {
    $resolvedBinaryPath = Resolve-FullPath -PathValue $BinaryPath
}

if ([string]::IsNullOrWhiteSpace($ChecksumsPath)) {
    $resolvedChecksumsPath = Join-Path $resolvedOutputDir 'SHA256SUMS.txt'
} else {
    $resolvedChecksumsPath = Resolve-FullPath -PathValue $ChecksumsPath
}

# 3. Fail-fast validation of all input files
$binaryItem = Assert-NonEmptyFile -Label 'Binary' -Path $resolvedBinaryPath
$expectedBinaryLength = [int64]$binaryItem.Length

$resolvedMcpBinaryPath = $null
$expectedMcpBinaryLength = [int64]0
$mcpEntryName = 'onigiri-mcp.exe'
if (-not [string]::IsNullOrWhiteSpace($McpBinaryPath)) {
    $resolvedMcpBinaryPath = Resolve-FullPath -PathValue $McpBinaryPath
    $mcpItem = Assert-NonEmptyFile -Label 'MCP sidecar binary' -Path $resolvedMcpBinaryPath
    $expectedMcpBinaryLength = [int64]$mcpItem.Length
}

$resolvedNsisPath = $null
if (-not [string]::IsNullOrWhiteSpace($NsisInstallerPath)) {
    $resolvedNsisPath = Resolve-FullPath -PathValue $NsisInstallerPath
    Assert-NonEmptyFile -Label 'NSIS installer' -Path $resolvedNsisPath | Out-Null
}

$resolvedAdditionalPaths = [System.Collections.Generic.List[string]]::new()
foreach ($extraPath in @($AdditionalArtifactPaths)) {
    if (-not [string]::IsNullOrWhiteSpace($extraPath)) {
        $resolvedExtra = Resolve-FullPath -PathValue $extraPath
        Assert-NonEmptyFile -Label 'Additional artifact' -Path $resolvedExtra | Out-Null
        $resolvedAdditionalPaths.Add($resolvedExtra)
    }
}

[System.IO.Directory]::CreateDirectory($resolvedOutputDir) | Out-Null
$checksumsParentDir = [System.IO.Path]::GetDirectoryName($resolvedChecksumsPath)
if (-not [string]::IsNullOrWhiteSpace($checksumsParentDir)) {
    [System.IO.Directory]::CreateDirectory($checksumsParentDir) | Out-Null
}

# 4. Stage clean portable folder and build deterministic ZIP via ZipArchive (NEVER Compress-Archive)
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$fixedTimestamp = [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
$archivePath = Join-Path $resolvedOutputDir $archiveFileName
$tempArchivePath = Join-Path $resolvedOutputDir ("." + $archiveFileName + ".tmp." + [Guid]::NewGuid().ToString('N'))
$stagingDir = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "cfm-portable-stage-" + [Guid]::NewGuid().ToString('N'))

$fileStream = $null
$archive = $null
try {
    # Stage clean directory tree: <binary_name>.exe, empty portable.flag, empty data/
    [System.IO.Directory]::CreateDirectory($stagingDir) | Out-Null
    $stagedExePath = Join-Path $stagingDir $exeEntryName
    $stagedFlagPath = Join-Path $stagingDir 'portable.flag'
    $stagedDataDir = Join-Path $stagingDir 'data'

    [System.IO.File]::Copy($resolvedBinaryPath, $stagedExePath, $true)
    $stagedMcpExePath = $null
    if ($null -ne $resolvedMcpBinaryPath) {
        $stagedMcpExePath = Join-Path $stagingDir $mcpEntryName
        [System.IO.File]::Copy($resolvedMcpBinaryPath, $stagedMcpExePath, $true)
        if ((Get-Item -LiteralPath $stagedMcpExePath).Length -ne $expectedMcpBinaryLength) {
            throw "Staged MCP sidecar size mismatch for '$stagedMcpExePath'."
        }
    }
    [System.IO.File]::WriteAllBytes($stagedFlagPath, [byte[]]@())
    [System.IO.Directory]::CreateDirectory($stagedDataDir) | Out-Null

    if ((Get-Item -LiteralPath $stagedExePath).Length -ne $expectedBinaryLength) {
        throw "Staged executable size mismatch for '$stagedExePath'."
    }
    if ((Get-Item -LiteralPath $stagedFlagPath).Length -ne 0) {
        throw "Staged portable.flag must be 0 bytes."
    }
    if (-not (Test-Path -LiteralPath $stagedDataDir -PathType Container)) {
        throw "Staged data/ directory was not created."
    }

    # Assemble deterministic POSIX forward-slash ZIP archive
    $fileStream = [System.IO.File]::Open(
        $tempArchivePath,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None
    )
    $archive = [System.IO.Compression.ZipArchive]::new(
        $fileStream,
        [System.IO.Compression.ZipArchiveMode]::Create,
        $false,
        $utf8NoBom
    )

    # Entry 1: Main executable (<binary_name>.exe)
    $exeEntry = $archive.CreateEntry($exeEntryName, [System.IO.Compression.CompressionLevel]::Optimal)
    $exeEntry.LastWriteTime = $fixedTimestamp
    $exeEntryStream = $exeEntry.Open()
    try {
        $srcExeStream = [System.IO.File]::OpenRead($stagedExePath)
        try {
            $srcExeStream.CopyTo($exeEntryStream)
        } finally {
            $srcExeStream.Dispose()
        }
    } finally {
        $exeEntryStream.Dispose()
    }

    # Optional Entry: Native Rust MCP stdio sidecar (onigiri-mcp.exe) alongside main executable
    if ($null -ne $stagedMcpExePath) {
        $mcpEntry = $archive.CreateEntry($mcpEntryName, [System.IO.Compression.CompressionLevel]::Optimal)
        $mcpEntry.LastWriteTime = $fixedTimestamp
        $mcpEntryStream = $mcpEntry.Open()
        try {
            $srcMcpStream = [System.IO.File]::OpenRead($stagedMcpExePath)
            try {
                $srcMcpStream.CopyTo($mcpEntryStream)
            } finally {
                $srcMcpStream.Dispose()
            }
        } finally {
            $mcpEntryStream.Dispose()
        }
    }

    # Entry 2: Explicit empty directory entry (data/) with DOS directory attribute bit 0x10
    # On Unix pwsh, also include POSIX 040755 mode bits so unzip preserves 0755 permissions.
    $dataEntry = $archive.CreateEntry('data/', [System.IO.Compression.CompressionLevel]::NoCompression)
    $dataEntry.LastWriteTime = $fixedTimestamp
    if ($null -ne $dataEntry.PSObject.Properties['ExternalAttributes']) {
        if ([System.IO.Path]::DirectorySeparatorChar -eq '/') {
            $dataEntry.ExternalAttributes = ((0x41ED -shl 16) -bor 0x10)
        } else {
            $dataEntry.ExternalAttributes = 0x10
        }
    }

    # Entry 3: Empty portable.flag marker file (0 bytes)
    $flagEntry = $archive.CreateEntry('portable.flag', [System.IO.Compression.CompressionLevel]::NoCompression)
    $flagEntry.LastWriteTime = $fixedTimestamp
    $flagEntryStream = $flagEntry.Open()
    try {
        $srcFlagStream = [System.IO.File]::OpenRead($stagedFlagPath)
        try {
            $srcFlagStream.CopyTo($flagEntryStream)
        } finally {
            $srcFlagStream.Dispose()
        }
    } finally {
        $flagEntryStream.Dispose()
    }

    $legalFiles = @('LICENSE', 'THIRD_PARTY_NOTICES.txt')
    foreach ($name in $legalFiles) {
        $path = Join-Path $repoRoot $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Item -LiteralPath $path).Length -eq 0) {
            throw "Missing release notice: $name"
        }
        $entry = $archive.CreateEntry($name, [System.IO.Compression.CompressionLevel]::Optimal)
        $entry.LastWriteTime = $fixedTimestamp
        $stream = $entry.Open()
        try {
            $bytes = [System.IO.File]::ReadAllBytes($path)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally {
            $stream.Dispose()
        }
    }
    $archive.Dispose()
    $archive = $null
    $fileStream.Dispose()
    $fileStream = $null

    # 5. Atomic pre-move read-back self-verification (layout + entry/deflate stream readability check)
    $verifyZip = [System.IO.Compression.ZipFile]::OpenRead($tempArchivePath)
    try {
        $verifiedEntries = @($verifyZip.Entries)
        $expectedEntryCount = if ($null -ne $stagedMcpExePath) { 6 } else { 5 }
        if ($verifiedEntries.Count -ne $expectedEntryCount) {
            throw "Portable ZIP self-check failed: expected exactly $expectedEntryCount entries, found $($verifiedEntries.Count)."
        }

        $entryMap = [System.Collections.Generic.Dictionary[string, int64]]::new([System.StringComparer]::Ordinal)
        foreach ($entry in $verifiedEntries) {
            $entryName = $entry.FullName
            if ($entryName.Contains('\') -or $entryName.Contains('..') -or $entryName.StartsWith('/')) {
                throw "Portable ZIP self-check failed: unsafe entry name '$entryName'."
            }
            if ($entryMap.ContainsKey($entryName)) {
                throw "Portable ZIP self-check failed: duplicate entry name '$entryName'."
            }
            $entryStream = $entry.Open()
            try {
                $entryStream.CopyTo([System.IO.Stream]::Null)
            } finally {
                $entryStream.Dispose()
            }
            $entryMap[$entryName] = [int64]$entry.Length
        }

        foreach ($requiredEntry in @($exeEntryName, 'data/', 'portable.flag')) {
            if (-not $entryMap.ContainsKey($requiredEntry)) {
                throw "Portable ZIP self-check failed: missing required entry '$requiredEntry'."
            }
        }

        foreach ($name in $legalFiles) {
            if (-not $entryMap.ContainsKey($name) -or $entryMap[$name] -ne (Get-Item -LiteralPath (Join-Path $repoRoot $name)).Length) {
                throw "Portable ZIP self-check failed for $name"
            }
        }
        if ($entryMap[$exeEntryName] -ne $expectedBinaryLength) {
            throw "Portable ZIP self-check failed: '$exeEntryName' length mismatch (expected $expectedBinaryLength, got $($entryMap[$exeEntryName]))."
        }
        if ($null -ne $stagedMcpExePath) {
            if (-not $entryMap.ContainsKey($mcpEntryName)) {
                throw "Portable ZIP self-check failed: missing required entry '$mcpEntryName'."
            }
            if ($entryMap[$mcpEntryName] -ne $expectedMcpBinaryLength) {
                throw "Portable ZIP self-check failed: '$mcpEntryName' length mismatch (expected $expectedMcpBinaryLength, got $($entryMap[$mcpEntryName]))."
            }
        }
        if ($entryMap['portable.flag'] -ne 0) {
            throw "Portable ZIP self-check failed: 'portable.flag' must be 0 bytes (got $($entryMap['portable.flag']))."
        }
        if ($entryMap['data/'] -ne 0) {
            throw "Portable ZIP self-check failed: 'data/' must be 0 bytes (got $($entryMap['data/']))."
        }
    } finally {
        try { $verifyZip.Dispose() } catch {}
    }

    # Clean atomic replace ONLY after pre-move self-verification succeeds (PS 5.1 and PS 7 compatible)
    if (Test-Path -LiteralPath $archivePath -PathType Leaf) {
        Remove-Item -LiteralPath $archivePath -Force
    }
    [System.IO.File]::Move($tempArchivePath, $archivePath)
} catch {
    if ($null -ne $archive) {
        try { $archive.Dispose() } catch {}
        $archive = $null
    }
    if ($null -ne $fileStream) {
        try { $fileStream.Dispose() } catch {}
        $fileStream = $null
    }
    if (Test-Path -LiteralPath $tempArchivePath) {
        Remove-Item -LiteralPath $tempArchivePath -Force -ErrorAction SilentlyContinue
    }
    throw
} finally {
    if ($null -ne $archive) {
        try { $archive.Dispose() } catch {}
    }
    if ($null -ne $fileStream) {
        try { $fileStream.Dispose() } catch {}
    }
    if (Test-Path -LiteralPath $stagingDir) {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 6. Collect artifacts and generate deterministic UTF-8 (no BOM, LF) SHA256SUMS.txt
$artifactCandidates = [System.Collections.Generic.List[string]]::new()
$artifactCandidates.Add($archivePath)
if ($null -ne $resolvedNsisPath) {
    $artifactCandidates.Add($resolvedNsisPath)
}
foreach ($extra in $resolvedAdditionalPaths) {
    $artifactCandidates.Add($extra)
}

$seenCaseInsensitive = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$artifactByName = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
$sortedNames = [System.Collections.Generic.List[string]]::new()

foreach ($artifactFullPath in $artifactCandidates) {
    $baseName = [System.IO.Path]::GetFileName($artifactFullPath)
    Assert-SafePathSegment -FieldName 'ArtifactFileName' -Value $baseName
    if (-not $seenCaseInsensitive.Add($baseName)) {
        throw "Duplicate artifact basename detected for SHA256SUMS.txt: '$baseName'."
    }
    $artifactByName[$baseName] = $artifactFullPath
    $sortedNames.Add($baseName)
}

$sortedNames.Sort([System.StringComparer]::Ordinal)

$checksumLines = [System.Collections.Generic.List[string]]::new()
foreach ($fileName in $sortedNames) {
    $fullPath = $artifactByName[$fileName]
    $hash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cnotmatch '^[0-9a-f]{64}\z') {
        throw "Unexpected SHA-256 format for '$fileName': '$hash'."
    }
    $checksumLines.Add(("{0}  {1}" -f $hash, $fileName))
}

$checksumContent = ($checksumLines -join "`n") + "`n"
$tempChecksumsPath = $resolvedChecksumsPath + ".tmp." + [Guid]::NewGuid().ToString('N')
try {
    [System.IO.File]::WriteAllText($tempChecksumsPath, $checksumContent, $utf8NoBom)
    $writtenBytes = [System.IO.File]::ReadAllBytes($tempChecksumsPath)
    if ($writtenBytes.Length -ge 3 -and $writtenBytes[0] -eq [byte]0xEF -and $writtenBytes[1] -eq [byte]0xBB -and $writtenBytes[2] -eq [byte]0xBF) {
        throw "Internal error: generated SHA256SUMS.txt unexpectedly contained a UTF-8 BOM."
    }
    if ($writtenBytes -contains [byte]0x0D) {
        throw "Internal error: generated SHA256SUMS.txt unexpectedly contained CR bytes."
    }

    if (Test-Path -LiteralPath $resolvedChecksumsPath -PathType Leaf) {
        Remove-Item -LiteralPath $resolvedChecksumsPath -Force
    }
    [System.IO.File]::Move($tempChecksumsPath, $resolvedChecksumsPath)
} catch {
    if (Test-Path -LiteralPath $tempChecksumsPath) {
        Remove-Item -LiteralPath $tempChecksumsPath -Force -ErrorAction SilentlyContinue
    }
    throw
}

Write-Host ("Packaged Portable ZIP: {0}" -f $archivePath)
Write-Host ("Generated Checksums  : {0}" -f $resolvedChecksumsPath)

[pscustomobject]@{
    Version         = $sanitizedVersion
    ArchiveFileName = $archiveFileName
    ArchivePath     = $archivePath
    ChecksumsPath   = $resolvedChecksumsPath
    Artifacts       = @($sortedNames.ToArray())
}
