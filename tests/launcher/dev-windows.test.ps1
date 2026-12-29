#Requires -Version 5.1
[CmdletBinding()]
# Exercise the same script entry point as the user's shell; never launch Tauri
# or write to real data/build directories. An explicit path is useful for red/green verification.
param([string]$Launcher = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'scripts/dev-windows.ps1'))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$fixture = Join-Path ([IO.Path]::GetTempPath()) ('onigiri-dev-' + [guid]::NewGuid().ToString('N'))
$origin = "$fixture local origin"
$scripts = Join-Path $fixture 'scripts'
$null = New-Item -ItemType Directory -Path $scripts
$null = New-Item -ItemType File -Path (Join-Path $fixture 'Cargo.toml')
$scriptPath = Join-Path $scripts 'dev-windows.ps1'
Copy-Item -LiteralPath $Launcher -Destination $scriptPath
$oldData = $env:CFM_DATA_DIR
$oldTarget = $env:CARGO_TARGET_DIR
$origCwd = (Get-Location).Path
$state = @{
    launches = New-Object 'System.Collections.Generic.List[object]'
    stopCalls = 0
    installCode = 0
    devCode = 0
}

function Assert-Equal($actual, $expected, [string]$label) {
    if ($actual -cne $expected -or (($null -eq $actual) -ne ($null -eq $expected))) {
        throw "${label}: expected [$expected], got [$actual]"
    }
}
function Invoke-FixtureGit([string]$directory) {
    & git -C $directory -c user.name=LauncherTest -c user.email=launcher@example.invalid -c commit.gpgSign=false @args
    if ($LASTEXITCODE -ne 0) { throw "Fixture git command failed: $args" }
}
function Publish-FixtureChange([string]$fileName, [string]$content) {
    Set-Content -LiteralPath (Join-Path $origin $fileName) -Encoding Ascii -Value $content
    Invoke-FixtureGit $origin add -- $fileName
    Invoke-FixtureGit $origin commit -q -m "Update $fileName"
}
function cargo { throw 'cargo should not be run directly' }
function Get-NetTCPConnection { param($LocalPort,$State) [pscustomobject]@{ OwningProcess = $PID } }
function Stop-Process { param($Id,[switch]$Force) $state.stopCalls++; throw 'Must not stop anything in this test' }
function pnpm {
    $state.launches.Add([pscustomobject]@{
        Data = $env:CFM_DATA_DIR
        Target = $env:CARGO_TARGET_DIR
        Cwd = (Get-Location).Path
        Argv = ($args -join ' ')
        Revision = if (Test-Path -LiteralPath 'version.txt') { Get-Content -LiteralPath 'version.txt' }
    })
    $global:LASTEXITCODE = if ($args[0] -eq 'install') { $state.installCode } else { $state.devCode }
}

try {
    $env:CFM_DATA_DIR = 'parent-data'
    $env:CARGO_TARGET_DIR = 'parent-target'
    $preview = (& $scriptPath -DataDir 'qa-data' -TargetDir 'qa-target' -DryRun -KillStalePort 6>&1 | Out-String)
    if ($preview -notmatch 'CFM_DATA_DIR\s*:\s*qa-data' -or $preview -notmatch 'CARGO_TARGET_DIR\s*:\s*qa-target') {
        throw 'Preview should display the resolved launch paths, not inherited values'
    }
    Assert-Equal $LASTEXITCODE 0 'Preview exit code'
    Assert-Equal $env:CFM_DATA_DIR 'parent-data' 'Preview inherited data'
    Assert-Equal $env:CARGO_TARGET_DIR 'parent-target' 'Preview inherited target'
    Assert-Equal $state.launches.Count 0 'Preview child launches'
    Assert-Equal $state.stopCalls 0 'Preview process stops'

    & $scriptPath -DataDir 'qa-data' -TargetDir 'qa-target' -SkipInstall
    Assert-Equal $LASTEXITCODE 0 'Successful child exit code'
    Assert-Equal $state.launches[0].Data 'qa-data' 'Child data override'
    Assert-Equal $state.launches[0].Target 'qa-target' 'Child target override'
    Assert-Equal $state.launches[0].Cwd $fixture 'Child working directory'
    Assert-Equal $state.launches[0].Argv '--dir apps/desktop tauri dev' 'Launch command'
    Assert-Equal $env:CFM_DATA_DIR 'parent-data' 'Success restores data'
    Assert-Equal $env:CARGO_TARGET_DIR 'parent-target' 'Success restores target'
    Assert-Equal (Get-Location).Path $origCwd 'Success restores working directory'

    & $scriptPath -SkipInstall
    Assert-Equal $state.launches[1].Data 'parent-data' 'Next launch inherits original data'
    Assert-Equal $state.launches[1].Target 'parent-target' 'Next launch inherits original target'

    $env:CFM_DATA_DIR = $null
    $env:CARGO_TARGET_DIR = $null
    $state.installCode = 21
    & $scriptPath -DataDir 'qa-data' -TargetDir 'qa-target'
    Assert-Equal $LASTEXITCODE 21 'Install failure code'
    Assert-Equal $state.launches.Count 3 'No dev after install failure'
    Assert-Equal $state.launches[2].Argv 'install' 'Install command'
    Assert-Equal $state.launches[2].Data 'qa-data' 'Install data override'
    Assert-Equal $state.launches[2].Target 'qa-target' 'Install target override'
    Assert-Equal $env:CFM_DATA_DIR $null 'Install failure restores absent data'
    Assert-Equal $env:CARGO_TARGET_DIR $null 'Install failure restores absent target'

    $state.devCode = 23
    & $scriptPath -DataDir 'qa-data' -TargetDir 'qa-target' -SkipInstall
    Assert-Equal $LASTEXITCODE 23 'Dev failure code'
    Assert-Equal $env:CFM_DATA_DIR $null 'Dev failure restores absent data'
    Assert-Equal $env:CARGO_TARGET_DIR $null 'Dev failure restores absent target'
    Assert-Equal (Get-Location).Path $origCwd 'Dev failure restores working directory'
    # Exercise real fetch/merge against a local origin, without GitHub or user data.
    $state.launches.Clear()
    $state.devCode = 0
    $state.installCode = 0
    $env:CFM_DATA_DIR = 'parent-data'
    $env:CARGO_TARGET_DIR = 'parent-target'
    $oldPrompt = $env:GIT_TERMINAL_PROMPT
    $oldInteractive = $env:GCM_INTERACTIVE
    # PowerShell 7.4+ can promote Git's expected status 1 to a terminating error.
    $PSNativeCommandUseErrorActionPreference = $true
    $null = New-Item -ItemType Directory -Path (Join-Path $fixture 'node_modules')
    $null = New-Item -ItemType Directory -Path (Join-Path $fixture 'apps/desktop/node_modules') -Force
    Set-Content -LiteralPath (Join-Path $fixture '.gitignore') -Encoding Ascii -Value 'node_modules/'
    Set-Content -LiteralPath (Join-Path $fixture 'version.txt') -Encoding Ascii -Value 'first'
    Invoke-FixtureGit $fixture init -q -b main
    Invoke-FixtureGit $fixture add -- .gitignore Cargo.toml scripts/dev-windows.ps1 version.txt
    Invoke-FixtureGit $fixture commit -q -m initial
    $initial = Invoke-FixtureGit $fixture rev-parse HEAD
    & $scriptPath
    Assert-Equal $state.launches[-1].Revision 'first' 'Missing origin uses local code'

    Invoke-FixtureGit $fixture clone -q --no-hardlinks . $origin
    Invoke-FixtureGit $fixture remote add origin $origin
    Publish-FixtureChange 'version.txt' 'second'
    & $scriptPath -DryRun
    Assert-Equal $state.launches.Count 1 'Preview still launches nothing with Git available'
    & $scriptPath -SkipUpdate
    Assert-Equal $state.launches[-1].Revision 'first' 'Explicit local mode'
    Assert-Equal (Invoke-FixtureGit $fixture for-each-ref refs/remotes/origin) $null 'Neither mode fetched'

    Invoke-FixtureGit $fixture switch -q -c topic
    & $scriptPath
    Assert-Equal (Invoke-FixtureGit $fixture branch --show-current) 'topic' 'Never switch branches'
    Assert-Equal (Invoke-FixtureGit $fixture rev-parse HEAD) $initial 'Never merge main into topic'
    Invoke-FixtureGit $fixture switch -q --detach
    & $scriptPath
    Assert-Equal (Invoke-FixtureGit $fixture rev-parse HEAD) $initial 'Never update a detached checkout'
    Invoke-FixtureGit $fixture switch -q main
    Invoke-FixtureGit $fixture bisect start --no-checkout
    & $scriptPath
    Assert-Equal (Invoke-FixtureGit $fixture rev-parse HEAD) $initial 'Do not interrupt an active bisect'
    Invoke-FixtureGit $fixture bisect reset
    Set-Content -LiteralPath (Join-Path $fixture 'version.txt') -Encoding Ascii -Value 'editing'
    & $scriptPath
    Assert-Equal $state.launches[-1].Revision 'editing' 'Do not replace an unstaged edit'
    Set-Content -LiteralPath (Join-Path $fixture 'version.txt') -Encoding Ascii -Value 'first'
    Set-Content -LiteralPath (Join-Path $fixture 'draft.txt') -Encoding Ascii -Value 'keep me'
    & $scriptPath
    Assert-Equal (Invoke-FixtureGit $fixture rev-parse HEAD) $initial 'Untracked work blocks update'
    Invoke-FixtureGit $fixture add -- draft.txt
    & $scriptPath
    Assert-Equal (Invoke-FixtureGit $fixture rev-parse HEAD) $initial 'Staged work blocks update'
    Assert-Equal (Invoke-FixtureGit $fixture show :draft.txt) 'keep me' 'Preserve index content'
    Invoke-FixtureGit $fixture restore --staged -- draft.txt
    Move-Item -LiteralPath (Join-Path $fixture 'draft.txt') -Destination (Join-Path $origin 'draft.txt')

    $state.launches.Clear()
    & $scriptPath
    Assert-Equal $LASTEXITCODE 0 'Fast-forward exit status'
    Assert-Equal $state.launches.Count 1 'Source-only update does not reinstall'
    Assert-Equal $state.launches[0].Revision 'second' 'Tauri sees new files on this same launch'
    Assert-Equal (Invoke-FixtureGit $fixture rev-parse HEAD) (Invoke-FixtureGit $origin rev-parse HEAD) 'Fast-forward without merge commit'
    Assert-Equal $env:GIT_TERMINAL_PROMPT $oldPrompt 'Fetch prompt setting did not leak'
    Assert-Equal $env:GCM_INTERACTIVE $oldInteractive 'Credential manager setting did not leak'
    Assert-Equal $PSNativeCommandUseErrorActionPreference $true 'Native command preference did not leak'

    Publish-FixtureChange 'pnpm-lock.yaml' 'lockfileVersion: 9'
    $state.launches.Clear()
    & $scriptPath -SkipInstall
    Assert-Equal $state.launches.Count 1 'SkipInstall still skips after lockfile change'
    $state.installCode = 37
    & $scriptPath
    Assert-Equal $LASTEXITCODE 37 'Dependency failure after update'
    Assert-Equal $state.launches.Count 2 'Dependency failure blocks Tauri'
    Assert-Equal $state.launches[-1].Argv 'install' 'Dependency refresh was attempted'
    $state.installCode = 0
    & $scriptPath
    Assert-Equal $state.launches[2].Argv 'install' 'Retry dependency refresh on next launch'
    Assert-Equal $state.launches[3].Argv '--dir apps/desktop tauri dev' 'Launch follows successful refresh'
    & $scriptPath
    Assert-Equal $state.launches.Count 5 'No repeated install on up-to-date launch'
    $null = New-Item -ItemType Directory -Path (Join-Path $origin 'apps/desktop') -Force
    Publish-FixtureChange 'apps/desktop/package.json' '{}'
    & $scriptPath
    Assert-Equal $state.launches[5].Argv 'install' 'Updated desktop manifest refreshes dependencies immediately'
    Assert-Equal $state.launches[6].Argv '--dir apps/desktop tauri dev' 'Same run uses refreshed dependencies'

    Invoke-FixtureGit $fixture remote set-url origin "$origin missing"
    & $scriptPath
    Assert-Equal $LASTEXITCODE 0 'Offline launch keeps dev exit code'
    Assert-Equal $state.launches[-1].Revision 'second' 'Offline launch uses local code'
    Invoke-FixtureGit $fixture remote set-url origin $origin
    Invoke-FixtureGit $fixture commit -q --allow-empty -m local
    $local = Invoke-FixtureGit $fixture rev-parse HEAD
    Publish-FixtureChange 'version.txt' 'third'
    & $scriptPath
    Assert-Equal (Invoke-FixtureGit $fixture rev-parse HEAD) $local 'Divergence preserves local commits'
    Assert-Equal $state.launches[-1].Revision 'second' 'Divergence launches local code'
    Assert-Equal (Get-Location).Path $origCwd 'Git runs preserve caller location'
    Write-Host 'Launcher regression checks passed.'
} finally {
    $env:CFM_DATA_DIR = $oldData
    $env:CARGO_TARGET_DIR = $oldTarget
    Remove-Item -LiteralPath $fixture -Recurse -Force
    if (Test-Path -LiteralPath $origin) { Remove-Item -LiteralPath $origin -Recurse -Force }
}

# A nonzero child status above is expected; do not leak it into the CI shell.
exit 0
