#Requires -Version 7.0
param([Parameter(Mandatory)][string]$Version)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Install and uninstall only on disposable, GitHub-hosted Windows machines.
if (-not $IsWindows -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'This test requires a fresh GitHub-hosted Windows runner.'
}
$installedData = Join-Path $env:LOCALAPPDATA 'Onigiri'
if ($env:CFM_DATA_DIR -or (Test-Path -LiteralPath $installedData) -or (Get-Process onigiri -ErrorAction SilentlyContinue)) {
    throw 'Expected a clean Windows user profile.'
}

. "$PSScriptRoot/windows-package-hash.ps1"

function Invoke-Installer([string]$Path, [string]$Arguments) {
    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "$Path exited with $($process.ExitCode)" }
}

function Test-Onigiri([string]$Folder, [string]$DataRoot, [switch]$Installed) {
    foreach ($name in 'onigiri.exe', 'onigiri-mcp.exe', 'LICENSE', 'THIRD_PARTY_NOTICES.txt') {
        $source = if ($name.EndsWith('.exe')) { "target/release/$name" } else { $name }
        $copy = Join-Path $Folder $name
        $expected = Get-ExpectedPackageHash $source -NsisMain:($Installed -and $name -eq 'onigiri.exe')
        if ((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -ne $expected) {
            throw "Packaged file differs from build output: $name"
        }
    }
    $db = Join-Path $DataRoot 'db/manager.db'
    if (Test-Path -LiteralPath $db) { throw 'Expected a fresh database on first launch' }
    $app = Start-Process -FilePath (Join-Path $Folder 'onigiri.exe') -WorkingDirectory $Folder -PassThru
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(60)
        do {
            Start-Sleep -Seconds 1
            $app.Refresh()
            if ($app.HasExited) { throw "Onigiri exited during startup: $($app.ExitCode)" }
            if ((Test-Path -LiteralPath $db -PathType Leaf) -and (Get-Item -LiteralPath $db).Length -gt 0) {
                $webview = Get-CimInstance Win32_Process -Filter "ParentProcessId = $($app.Id) AND Name = 'msedgewebview2.exe'"
                if ($webview -and $app.MainWindowHandle -ne 0 -and $app.Responding) {
                    Start-Sleep -Seconds 3
                    $app.Refresh()
                    if ($app.HasExited -or -not $app.Responding) { throw 'Unstable application window' }
                    Write-Host "Onigiri started with WebView2 and created $db"
                    return
                }
            }
        } while ([DateTime]::UtcNow -lt $deadline)
        throw "Startup timed out in $Folder (window: $($app.MainWindowHandle), database: $(Test-Path -LiteralPath $db))"
    } finally {
        if (-not $app.HasExited) {
            [void]$app.CloseMainWindow()
            # The exit guard may require confirmation or minimize to tray.
            if (-not $app.WaitForExit(5000)) {
                $app.Kill($true)
                if (-not $app.WaitForExit(10000)) { throw 'Onigiri did not stop' }
            }
        }
        $app.Dispose()
    }
}

$root = Join-Path $env:RUNNER_TEMP ("onigiri-" + [guid]::NewGuid().ToString('N'))
$portable = Join-Path $root 'Portable'
$install = Join-Path $root 'Installed'
$base = "dist-release/onigiri-$Version-windows-x64"
Expand-Archive -LiteralPath "$base-portable.zip" -DestinationPath $portable
Test-Onigiri $portable (Join-Path $portable 'data')
if (Test-Path -LiteralPath (Join-Path $installedData 'db/manager.db')) {
    throw 'Portable mode wrote to the installed database'
}

# NSIS requires /D to be the last argument, with no quotation marks.
Invoke-Installer "$base-setup.exe" "/S /D=$install"
# Some NSIS templates retain the current-user default instead of /D.
if (-not (Test-Path -LiteralPath (Join-Path $install 'uninstall.exe')) -and
    (Test-Path -LiteralPath (Join-Path $installedData 'uninstall.exe'))) {
    $install = $installedData
}
$uninstaller = Join-Path $install 'uninstall.exe'
if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) { throw 'Missing NSIS uninstaller' }
try {
    if (Test-Path -LiteralPath (Join-Path $install 'portable.flag')) { throw 'Unexpected portable flag' }
    Test-Onigiri $install $installedData -Installed
} finally {
    Invoke-Installer $uninstaller '/S'
}
foreach ($name in 'onigiri.exe', 'onigiri-mcp.exe', 'uninstall.exe') {
    if (Test-Path -LiteralPath (Join-Path $install $name)) { throw "Uninstall left behind $name" }
}
Write-Host 'Portable launch, silent installation, installed launch and silent removal passed.'
