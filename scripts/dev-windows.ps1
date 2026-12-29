#Requires -Version 5.1
<#
.SYNOPSIS
    One-click isolated Windows launcher for `pnpm --dir apps/desktop tauri dev`.

.DESCRIPTION
    Updates a clean main checkout from origin/main by fast-forward only. Network failures
    leave the local checkout usable. Use -SkipUpdate for an explicitly local launch.
    Configures isolated CFM_DATA_DIR and optional CARGO_TARGET_DIR (preferring D:\onigiri-dev-data
    and D:\cfm-target when D:\ exists, or %LOCALAPPDATA%\Onigiri-Dev otherwise), checks for stale
    processes occupying Vite port 1420, installs missing or changed dependencies, and launches
    Tauri v2 dev mode from the repository root.

    Compatible with both Windows PowerShell 5.1 and PowerShell 7+ (pwsh).

.EXAMPLE
    .\scripts\dev-windows.ps1
    Launches Onigiri desktop in Tauri dev mode with isolated runtime data and Cargo target dir.

.EXAMPLE
    .\scripts\dev-windows.cmd -SkipUpdate
    Uses the local source without contacting the Git remote.

.EXAMPLE
    .\scripts\dev-windows.ps1 -KillStalePort
    Terminates any leftover listener on TCP port 1420 before starting Tauri dev.

.EXAMPLE
    .\scripts\dev-windows.ps1 -DataDir "D:\tmp-onigiri" -DryRun
    Prints the resolved configuration and launch command without starting Tauri or changing the caller's environment.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$DataDir,

    [Parameter(Mandatory = $false)]
    [string]$TargetDir,

    [Parameter(Mandatory = $false)]
    [switch]$SkipInstall,

    [Parameter(Mandatory = $false)]
    [switch]$SkipUpdate,

    [Parameter(Mandatory = $false)]
    [switch]$KillStalePort,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$TauriArgs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# A detached HEAD, changed dependency files and divergent histories use Git exit
# status 1 as a normal result. Handle native status codes in this script's scope.
$PSNativeCommandUseErrorActionPreference = $false

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $repoRoot 'Cargo.toml') -PathType Leaf)) {
    throw "Unable to locate repository root from script path: $PSScriptRoot"
}

foreach ($tool in @('pnpm', 'cargo')) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required tool '$tool' was not found on PATH. See docs/BUILD.md."
    }
}

$hasDriveD = Test-Path -LiteralPath 'D:\'

if (-not [string]::IsNullOrWhiteSpace($DataDir)) {
    $resolvedDataDir = $DataDir.Trim()
} elseif (-not [string]::IsNullOrWhiteSpace($env:CFM_DATA_DIR)) {
    $resolvedDataDir = $env:CFM_DATA_DIR.Trim()
} elseif ($hasDriveD) {
    $resolvedDataDir = 'D:\onigiri-dev-data'
} else {
    $localAppData = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $env:LOCALAPPDATA
    } else {
        Join-Path $env:USERPROFILE 'AppData\Local'
    }
    $resolvedDataDir = Join-Path $localAppData 'Onigiri-Dev'
}

if (-not [string]::IsNullOrWhiteSpace($TargetDir)) {
    $resolvedTargetDir = $TargetDir.Trim()
} elseif (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    $resolvedTargetDir = $env:CARGO_TARGET_DIR.Trim()
} elseif ($hasDriveD) {
    $resolvedTargetDir = 'D:\cfm-target'
} else {
    $resolvedTargetDir = ''
}

# Bound only the network phase. Never interrupt Git while it is writing the working tree.
function Invoke-MainFetch {
    param([string]$GitPath)
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $GitPath
    $start.WorkingDirectory = $repoRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardError = $true
    $start.EnvironmentVariables['GIT_TERMINAL_PROMPT'] = '0'
    $start.EnvironmentVariables['GCM_INTERACTIVE'] = 'Never'
    $start.Arguments = 'fetch --quiet --no-prune --no-tags --no-recurse-submodules --no-write-fetch-head origin refs/heads/main:refs/remotes/origin/main'
    $fetch = [System.Diagnostics.Process]::Start($start)
    try {
        # Drain Git's diagnostics without echoing private remote URLs to the console.
        $null = $fetch.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        if (-not $fetch.WaitForExit(20000)) {
            # Windows PowerShell 5.1 lacks Process.Kill(entireProcessTree).
            if ($PSVersionTable.PSVersion.Major -ge 7) {
                $fetch.Kill($true)
            } else {
                & "$env:SystemRoot\System32\taskkill.exe" /PID $fetch.Id /T /F | Out-Null
            }
            Write-Warning 'GitHub check timed out after 20 seconds. Starting local code.'
            return $false
        }
        if ($fetch.ExitCode -ne 0) {
            Write-Warning 'Could not fetch origin/main. Check network and Git access. Starting local code.'
            return $false
        }
        return $true
    } finally {
        $fetch.Dispose()
    }
}

function Update-DevCheckout {
    if (-not (Test-Path -LiteralPath (Join-Path $repoRoot '.git'))) {
        Write-Warning 'No Git checkout here. Starting local code.'
        return
    }
    $git = Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $git) {
        Write-Warning 'Git was not found on PATH. Starting local code.'
        return
    }
    $gitPath = $git.Source
    if ($env:GIT_DIR -or $env:GIT_WORK_TREE -or $env:GIT_INDEX_FILE) {
        Write-Warning 'Custom Git paths detected. Skipping automatic update.'
        return
    }
    $branch = & $gitPath -C $repoRoot symbolic-ref --quiet HEAD
    if ($LASTEXITCODE -ne 0 -or $branch -cne 'refs/heads/main') {
        Write-Warning 'Not on main. Keeping the current checkout without switching branches.'
        return
    }
    $remotes = @(& $gitPath -C $repoRoot remote)
    if ($LASTEXITCODE -ne 0 -or $remotes -cnotcontains 'origin') {
        Write-Warning 'Git remote origin is missing. Starting local code.'
        return
    }
    Write-Host '[onigiri-dev] Checking GitHub for updates (origin/main)...' -ForegroundColor Cyan
    try {
        if (-not (Invoke-MainFetch -GitPath $gitPath)) { return }
    } catch {
        Write-Warning 'Git fetch could not complete. Starting local code.'
        return
    }

    $before = & $gitPath -C $repoRoot rev-parse --verify refs/heads/main
    if ($LASTEXITCODE -ne 0) { throw 'Cannot identify the local commit.' }
    $latest = & $gitPath -C $repoRoot rev-parse --verify refs/remotes/origin/main
    if ($LASTEXITCODE -ne 0) { throw 'Cannot identify the fetched commit.' }
    if ($before -eq $latest) {
        Write-Host "[onigiri-dev] Already up to date ($($before.Substring(0, 8)))."
        return
    }
    & $gitPath -C $repoRoot merge-base --is-ancestor $before $latest
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'Local main is ahead of or has diverged from origin/main. Keeping local commits.'
        return
    }
    # Recheck after the network wait, including staged edits and untracked files.
    $branch = & $gitPath -C $repoRoot symbolic-ref --quiet HEAD
    if ($LASTEXITCODE -ne 0 -or $branch -cne 'refs/heads/main') {
        throw 'The current branch changed during update. Please restart the launcher.'
    }
    $gitDir = & $gitPath -C $repoRoot rev-parse --absolute-git-dir
    if ($LASTEXITCODE -ne 0) { throw 'Cannot locate Git metadata.' }
    foreach ($operation in @('MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-apply', 'rebase-merge', 'sequencer', 'BISECT_START')) {
        if (Test-Path -LiteralPath (Join-Path $gitDir $operation)) {
            Write-Warning 'A Git operation is in progress. Skipping automatic update.'
            return
        }
    }
    $status = & $gitPath -C $repoRoot status --porcelain --untracked-files=normal
    if ($LASTEXITCODE -ne 0 -or $status) {
        Write-Warning 'Working tree is not clean. Commit or stash changes before updating. Starting local code.'
        return
    }
    & $gitPath -C $repoRoot diff --quiet $before $latest -- pnpm-lock.yaml pnpm-workspace.yaml package.json apps/desktop/package.json .npmrc
    if ($LASTEXITCODE -gt 1) { throw 'Cannot check dependency changes.' }
    $depsChanged = $LASTEXITCODE -eq 1
    & $gitPath -C $repoRoot merge --ff-only --no-autostash --no-overwrite-ignore --quiet $latest
    if ($LASTEXITCODE -ne 0) {
        throw 'Fast-forward failed. Check git status before restarting. No reset was attempted.'
    }
    Write-Host "[onigiri-dev] Updated main $($before.Substring(0, 8)) -> $($latest.Substring(0, 8))." -ForegroundColor Green
    if ($depsChanged -and (Test-Path -LiteralPath $rootNodeModules -PathType Container)) {
        # Keep this pending across -SkipInstall and failed installs, even when the next fetch is a no-op.
        if (-not (Test-Path -LiteralPath $installPending)) {
            [IO.File]::Open($installPending, [IO.FileMode]::CreateNew).Dispose()
        }
    }
}

$rootNodeModules = Join-Path $repoRoot 'node_modules'
$desktopNodeModules = Join-Path $repoRoot 'apps\desktop\node_modules'
$installPending = Join-Path $rootNodeModules '.onigiri-install-pending'
if ($SkipUpdate) {
    Write-Host '[onigiri-dev] Git update skipped (-SkipUpdate).'
} elseif ($DryRun) {
    Write-Host '[onigiri-dev] Preview only. Would check origin/main and fast-forward a clean main checkout.'
} else {
    Update-DevCheckout
}

function Get-ListeningPidsOnPort {
    param([int]$Port)
    $pids = @()
    if (Get-Command 'Get-NetTCPConnection' -ErrorAction SilentlyContinue) {
        try {
            $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
            if ($conns) {
                $pids = @($conns | Select-Object -ExpandProperty OwningProcess -Unique | Where-Object { $_ -gt 0 })
            }
        } catch {
            $pids = @()
        }
    }
    return $pids
}

$vitePort = 1420
$stalePids = @(Get-ListeningPidsOnPort -Port $vitePort)
if ($stalePids.Count -gt 0) {
    $details = foreach ($ownerPid in $stalePids) {
        $proc = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
        if ($proc) { "$($proc.ProcessName) (PID $ownerPid)" } else { "PID $ownerPid" }
    }
    if ($KillStalePort -and -not $DryRun) {
        Write-Host "[onigiri-dev] Stopping listener(s) on port ${vitePort}: $($details -join ', ')" -ForegroundColor Yellow
        foreach ($ownerPid in $stalePids) {
            Stop-Process -Id $ownerPid -Force -ErrorAction SilentlyContinue
        }
        Start-Sleep -Milliseconds 300
    } else {
        Write-Warning "TCP port $vitePort is currently in use by: $($details -join ', '). Re-run with -KillStalePort if Tauri fails to bind Vite."
    }
}

$needsInstall = (-not $SkipInstall) -and (
    (Test-Path -LiteralPath $installPending -PathType Leaf) -or
    (-not (Test-Path -LiteralPath $rootNodeModules -PathType Container)) -or
    (-not (Test-Path -LiteralPath $desktopNodeModules -PathType Container))
)

$tauriCmdArgs = @('--dir', 'apps/desktop', 'tauri', 'dev')
if ($TauriArgs -and $TauriArgs.Count -gt 0) {
    $tauriCmdArgs += $TauriArgs
}

Write-Host ''
Write-Host '=== Onigiri Tauri Dev Launcher ===' -ForegroundColor Cyan
Write-Host "  Repo             : $repoRoot"
Write-Host "  CFM_DATA_DIR     : $resolvedDataDir"
if (-not [string]::IsNullOrWhiteSpace($resolvedTargetDir)) {
    Write-Host "  CARGO_TARGET_DIR : $resolvedTargetDir"
} else {
    Write-Host '  CARGO_TARGET_DIR : (default workspace target/)'
}
Write-Host "  Command          : pnpm $($tauriCmdArgs -join ' ')"
if ($needsInstall) {
    Write-Host '  Pre-step         : pnpm install (missing or updated dependencies)'
}
Write-Host ''

if ($DryRun) {
    exit 0
}

# Scope launch overrides to this invocation so subsequent runs reuse the caller's settings.
$previousDataDir = $env:CFM_DATA_DIR
$previousTargetDir = $env:CARGO_TARGET_DIR
$overrideTargetDir = -not [string]::IsNullOrWhiteSpace($resolvedTargetDir)
Push-Location -LiteralPath $repoRoot
try {
    $env:CFM_DATA_DIR = $resolvedDataDir
    if ($overrideTargetDir) {
        $env:CARGO_TARGET_DIR = $resolvedTargetDir
    }

    if ($needsInstall) {
        Write-Host '[onigiri-dev] Installing workspace dependencies...' -ForegroundColor Yellow
        & pnpm install
        if ($LASTEXITCODE -ne 0) {
            exit $LASTEXITCODE
        }
        if (Test-Path -LiteralPath $installPending -PathType Leaf) {
            [IO.File]::Delete($installPending)
        }
    }

    & pnpm @tauriCmdArgs
    exit $LASTEXITCODE
} finally {
    try {
        $env:CFM_DATA_DIR = $previousDataDir
        if ($overrideTargetDir) {
            $env:CARGO_TARGET_DIR = $previousTargetDir
        }
    } finally {
        Pop-Location
    }
}
