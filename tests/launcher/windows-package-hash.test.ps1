#Requires -Version 7.0
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../../scripts/windows-package-hash.ps1"

$file = [IO.Path]::GetTempFileName()
try {
    $encoding = [Text.Encoding]::Latin1
    $prefix = "MZ`0`u{ff}"
    $suffix = "__TAURI_BUNDLE_TYPE_VAR_UNK`0"
    $plain = $encoding.GetBytes($prefix + '__TAURI_BUNDLE_TYPE_VAR_UNK' + $suffix)
    $nsis = $encoding.GetBytes($prefix + '__TAURI_BUNDLE_TYPE_VAR_NSS' + $suffix)
    [IO.File]::WriteAllBytes($file, $plain)
    $original = (Get-FileHash -LiteralPath $file).Hash
    $expected = Get-ExpectedPackageHash $file -NsisMain
    if ($expected -eq $original -or (Get-ExpectedPackageHash $file) -ne $original) {
        throw 'Portable and installed hashes must be distinct and the source unchanged'
    }
    [IO.File]::WriteAllBytes($file, $nsis)
    if ((Get-FileHash -LiteralPath $file).Hash -ne $expected) { throw 'Wrong NSIS marker change' }
    $nsis[0] = 0
    [IO.File]::WriteAllBytes($file, $nsis)
    if ((Get-FileHash -LiteralPath $file).Hash -eq $expected) { throw 'Unexpected change accepted' }
    [IO.File]::WriteAllText($file, 'no marker')
    try {
        Get-ExpectedPackageHash $file -NsisMain
        throw 'Missing marker accepted'
    } catch {
        if ($_.Exception.Message -notlike 'Missing Tauri bundle marker*') { throw }
    }
    Write-Host 'Windows package hash tests passed.'
} finally {
    [IO.File]::Delete($file)
}
