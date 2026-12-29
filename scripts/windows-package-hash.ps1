#Requires -Version 7.0

function Get-ExpectedPackageHash([string]$Source, [switch]$NsisMain) {
    if (-not $NsisMain) {
        return (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash
    }

    # tauri-bundler's patch_binary replaces only the first marker before
    # building NSIS, then restores the original exe used by the portable ZIP.
    # Reproduce that change in memory, never modifying either file on disk.
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Source).Path)
    $marker = '__TAURI_BUNDLE_TYPE_VAR_UNK'
    # Latin-1 preserves the byte offset even across non-ASCII binary data.
    $offset = [Text.Encoding]::Latin1.GetString($bytes).IndexOf($marker, [StringComparison]::Ordinal)
    if ($offset -lt 0) { throw 'Missing Tauri bundle marker in build output' }
    [Text.Encoding]::ASCII.GetBytes('__TAURI_BUNDLE_TYPE_VAR_NSS').CopyTo($bytes, $offset)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
}
