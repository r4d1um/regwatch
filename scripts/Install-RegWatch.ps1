#Requires -Version 5.1
# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Installs or upgrades the RegWatch Windows service, with rollback on any failure.
.DESCRIPTION
    Shared state bitmask -> Preflight checks -> Prepare tasks + checks -> Execute tasks + post-checks
    -> commit, or rollback of every task that ran.

    Installs regwatch.exe to Program Files, creates the data folder (readable by
    SYSTEM and Administrators only, because hive snapshots can hold secrets),
    registers the service, starts it and checks its /healthz endpoint. An
    upgrade backs up the old binary and restores it if anything fails.
.EXAMPLE
    ./Install-RegWatch.ps1 -Binary .\regwatch.exe -PreflightOnly   # only the Preflight checks
    ./Install-RegWatch.ps1 -Binary .\regwatch.exe -WhatIf          # show which tasks would run
    ./Install-RegWatch.ps1 -Binary .\regwatch.exe -Upgrade         # replace an installed version
    ./Install-RegWatch.ps1 -Binary .\regwatch.exe -Json            # machine-readable result
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Parameters are read inside the check and task script blocks.')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$PreflightOnly,
    [switch]$Json,
    [switch]$NoRollback,
    [switch]$Upgrade,
    [string]$Binary      = (Join-Path (Get-Location).Path 'regwatch.exe'),
    [string]$InstallDir  = $(if ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'RegWatch' } else { '/opt/regwatch' }),
    [string]$DataDir     = $(if ($env:ProgramData) { Join-Path $env:ProgramData 'RegWatch' } else { '/var/lib/regwatch' }),
    [string]$ServiceName = 'RegWatch',
    [int]$Port           = 8765,
    [int]$HealthTimeoutSec = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# === CONFIG 1: shared bitmask - one bit per check/task, append only =========
[Flags()] enum State {
    None               = 0
    # Preflight checks
    IsWindows          = 1        # 0x00001
    IsAdmin            = 2        # 0x00002
    BinaryExists       = 4        # 0x00004
    BinaryRuns         = 8        # 0x00008
    DiskSpaceOk        = 16       # 0x00010
    ServiceInstallable = 32       # 0x00020
    # Prepare tasks + checks
    DataDirReady       = 64       # 0x00040  task
    OldServiceStopped  = 128      # 0x00080  task
    OldBinaryBackedUp  = 256      # 0x00100  task
    InstallDirWritable = 512      # 0x00200  check
    # Execute tasks + post checks
    BinaryInstalled    = 1024     # 0x00400  task
    ServiceRegistered  = 2048     # 0x00800  task
    ServiceRecoverySet = 4096     # 0x01000  task
    ServiceStarted     = 8192     # 0x02000  task
    ServiceRunning     = 16384    # 0x04000  check
    HealthOk           = 32768    # 0x08000  check
    VersionMatches     = 65536    # 0x10000  check (optional)
}

# === CONFIG 2: checks and tasks =============================================
function Get-BinaryVersion ([string]$Path) {
    # "regwatch 0.1.0" -> "0.1.0"
    $out = & $Path version 2>$null | Select-Object -First 1
    if ($out -match '^regwatch\s+(\S+)') { $Matches[1] } else { $null }
}

function Get-Health ([string]$Path) {
    $deadline = (Get-Date).AddSeconds($HealthTimeoutSec)
    do {
        try {
            return Invoke-RestMethod -Uri "http://127.0.0.1:$Port$Path" -TimeoutSec 3 -UseBasicParsing
        } catch {
            Start-Sleep -Milliseconds 500
        }
    } while ((Get-Date) -lt $deadline)
    $null
}

function New-ScriptContext {
    $script:Target          = Join-Path $InstallDir 'regwatch.exe'
    $script:Backup          = "$Target.bak"
    $script:CreatedDataDir  = $false
    $script:CreatedService  = $false
    $script:StoppedService  = $false
    $script:CopiedBinary    = $false
    $script:NewVersion      = $null

    $checks = @(
        # -- Preflight --
        [pscustomobject]@{ State = [State]::IsWindows; Phase = 'Preflight'
            Test = { $env:OS -eq 'Windows_NT' }
            Hint = 'RegWatch is a Windows service' }
        [pscustomobject]@{ State = [State]::IsAdmin; Phase = 'Preflight'
            Test = {
                $env:OS -eq 'Windows_NT' -and
                ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                    [Security.Principal.WindowsBuiltInRole]::Administrator) }
            Hint = 'Run from an elevated PowerShell' }
        [pscustomobject]@{ State = [State]::BinaryExists; Phase = 'Preflight'
            Test = { Test-Path -LiteralPath $Binary -PathType Leaf }
            Hint = "$Binary not found (use -Binary)" }
        [pscustomobject]@{ State = [State]::BinaryRuns; Phase = 'Preflight'
            Test = {
                if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) { return $false }
                $script:NewVersion = Get-BinaryVersion $Binary
                [bool]$script:NewVersion }
            Hint = "$Binary does not answer 'version' (wrong file or architecture?)" }
        [pscustomobject]@{ State = [State]::DiskSpaceOk; Phase = 'Preflight'
            Test = {
                $root = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($DataDir))
                ([IO.DriveInfo]::new($root)).AvailableFreeSpace -ge 2GB }
            Hint = 'Free at least 2 GB for the hive snapshots' }
        [pscustomobject]@{ State = [State]::ServiceInstallable; Phase = 'Preflight'
            Test = { $Upgrade -or -not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) }
            Hint = "Service $ServiceName exists already; use -Upgrade to replace it" }

        # -- Prepare checks --
        [pscustomobject]@{ State = [State]::InstallDirWritable; Phase = 'Prepare'
            Test = {
                $probe = Join-Path $InstallDir ".probe-$PID"
                try   { [IO.File]::WriteAllText($probe, 'x'); Remove-Item -LiteralPath $probe -Force; $true }
                catch { $false } }
            Hint = "No write access to $InstallDir" }

        # -- Post checks --
        [pscustomobject]@{ State = [State]::ServiceRunning; Phase = 'Post'
            Test = {
                $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
                $null -ne $svc -and $svc.Status -eq 'Running' }
            Hint = "Service $ServiceName is not running (see the Application event log)" }
        [pscustomobject]@{ State = [State]::HealthOk; Phase = 'Post'
            Test = { $h = Get-Health '/healthz'; $null -ne $h -and "$($h.status)" -eq 'ok' }
            Hint = "http://127.0.0.1:$Port/healthz did not report ok within $HealthTimeoutSec s" }
        [pscustomobject]@{ State = [State]::VersionMatches; Phase = 'Post'; Optional = $true
            Test = { $v = Get-Health '/version'; $null -ne $v -and "$($v.version)" -eq $script:NewVersion }
            Hint = 'The running service reports a different version than the installed binary' }
    )

    $tasks = @(
        # -- Prepare --
        [pscustomobject]@{ State = [State]::DataDirReady; Phase = 'Prepare'
            Run = {
                $script:CreatedDataDir = -not (Test-Path -LiteralPath $DataDir)
                foreach ($d in @($DataDir, (Join-Path $DataDir 'reports'), (Join-Path $DataDir 'work'))) {
                    New-Item -ItemType Directory -Path $d -Force | Out-Null
                }
                # SYSTEM and Administrators only: snapshots can contain secrets.
                & icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "icacls failed with exit code $LASTEXITCODE" } }
            Verify = { Test-Path -LiteralPath (Join-Path $DataDir 'work') -PathType Container }
            Undo   = { if ($script:CreatedDataDir) { Remove-Item -LiteralPath $DataDir -Recurse -Force -ErrorAction SilentlyContinue } } }
        [pscustomobject]@{ State = [State]::OldServiceStopped; Phase = 'Prepare'
            Requires = [State]::ServiceInstallable
            Run = {
                $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
                if ($svc -and $svc.Status -ne 'Stopped') {
                    Stop-Service -Name $ServiceName -Force
                    $script:StoppedService = $true
                } }
            Verify = {
                $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
                -not $svc -or $svc.Status -eq 'Stopped' }
            Undo = { if ($script:StoppedService) { Start-Service -Name $ServiceName } } }
        [pscustomobject]@{ State = [State]::OldBinaryBackedUp; Phase = 'Prepare'
            Requires = [State]::OldServiceStopped
            Run = {
                New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
                if (Test-Path -LiteralPath $Target) { Move-Item -LiteralPath $Target -Destination $Backup -Force } }
            Verify = { -not (Test-Path -LiteralPath $Target) }
            Undo   = { if (Test-Path -LiteralPath $Backup) { Move-Item -LiteralPath $Backup -Destination $Target -Force } }
            Commit = { Remove-Item -LiteralPath $Backup -Force -ErrorAction SilentlyContinue } }

        # -- Execute --
        [pscustomobject]@{ State = [State]::BinaryInstalled; Phase = 'Execute'
            Requires = [State]'BinaryRuns, InstallDirWritable, OldBinaryBackedUp'
            Run = {
                Copy-Item -LiteralPath $Binary -Destination $Target
                $script:CopiedBinary = $true }
            Verify = { (Get-BinaryVersion $Target) -eq $script:NewVersion }
            Undo   = { if ($script:CopiedBinary) { Remove-Item -LiteralPath $Target -Force -ErrorAction SilentlyContinue } } }
        [pscustomobject]@{ State = [State]::ServiceRegistered; Phase = 'Execute'
            Requires = [State]::BinaryInstalled
            Run = {
                if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
                    New-Service -Name $ServiceName -BinaryPathName "`"$Target`" service -data `"$DataDir`" -listen 127.0.0.1:$Port" -DisplayName 'RegWatch' `
                        -Description 'Documents the registry changes made by installers.' -StartupType Automatic | Out-Null
                    $script:CreatedService = $true
                } }
            Verify = { [bool](Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) }
            Undo   = {
                if ($script:CreatedService) {
                    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
                    & sc.exe delete $ServiceName | Out-Null
                } } }
        [pscustomobject]@{ State = [State]::ServiceRecoverySet; Phase = 'Execute'
            Requires = [State]::ServiceRegistered
            # restart after 5 s on the first two failures; counter resets after a day
            Run = {
                & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000// | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "sc.exe failure returned $LASTEXITCODE" }
                # also restart when the service stops itself with an error (lost ETW session)
                & sc.exe failureflag $ServiceName 1 | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "sc.exe failureflag returned $LASTEXITCODE" } } }
        [pscustomobject]@{ State = [State]::ServiceStarted; Phase = 'Execute'
            Requires = [State]'ServiceRegistered, DataDirReady'
            Run  = { Start-Service -Name $ServiceName }
            Undo = { Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue } }
    )

    New-CheckContext -Checks $checks -Tasks $tasks
}

# === ENGINE - copy unchanged ================================================
function New-CheckContext ([object[]]$Checks, [object[]]$Tasks) {
    @{
        State    = [State]::None
        Errors   = @{}
        Checks   = @($Checks)
        Tasks    = @($Tasks)
        Done     = [System.Collections.Generic.List[object]]::new()   # tasks that ran, for rollback/commit
        Rollback = [ordered]@{}
        Json     = $false
        Step     = 'Preflight'
        ExitCode = 0
    }
}

function Get-Field ($Obj, [string]$Name, $Default = $null) {
    $p = $Obj.PSObject.Properties[$Name]
    if ($p) { $p.Value } else { $Default }
}

function Add-State    ($Ctx, [State]$Flag) { $Ctx.State = [State]([long]$Ctx.State -bor [long]$Flag) }
function Remove-State ($Ctx, [State]$Flag) { $Ctx.State = [State]([long]$Ctx.State -band -bnot [long]$Flag) }
function Test-State   ($Ctx, [State]$Flag) { ([long]$Ctx.State -band [long]$Flag) -eq [long]$Flag }
function Get-Missing  ($Ctx, [State]$Mask) { [State]([long]$Mask -band -bnot [long]$Ctx.State) }

# Required mask of a phase: its non-optional checks and/or all its tasks
function Get-PhaseMask ($Ctx, [string]$Phase, [switch]$Checks, [switch]$Tasks) {
    [long]$m = 0
    if ($Checks) {
        foreach ($c in $Ctx.Checks) {
            if ($c.Phase -eq $Phase -and -not (Get-Field $c 'Optional' $false)) { $m = $m -bor [long]$c.State }
        }
    }
    if ($Tasks) {
        foreach ($t in $Ctx.Tasks) { if ($t.Phase -eq $Phase) { $m = $m -bor [long]$t.State } }
    }
    [State]$m
}

function Assert-State ($Ctx, [string]$What, [State]$Mask) {
    $missing = Get-Missing $Ctx $Mask
    if ([long]$missing -ne 0) {
        throw ("{0} blocked, missing: {1} (0x{2:X})" -f $What, $missing, [long]$missing)
    }
}

function Invoke-Checks ($Ctx, [string]$Phase) {
    foreach ($c in @($Ctx.Checks | Where-Object Phase -eq $Phase)) {
        $name = $c.State.ToString()
        Remove-State $Ctx $c.State
        $Ctx.Errors.Remove($name)
        try {
            if ([bool](& $c.Test | Select-Object -Last 1)) { Add-State $Ctx $c.State }
        } catch {
            $Ctx.Errors[$name] = $_.Exception.Message
        }
    }
}

function Invoke-TaskList {
    [CmdletBinding(SupportsShouldProcess)] param($Ctx, [string]$Phase)
    foreach ($t in @($Ctx.Tasks | Where-Object Phase -eq $Phase)) {
        $name = $t.State.ToString()
        if (-not $PSCmdlet.ShouldProcess($name, "$Phase task")) { continue }
        try {
            Assert-State $Ctx "$Phase/$name" (Get-Field $t 'Requires' ([State]::None))
            $Ctx.Done.Add($t)                 # from here on it may have changed something
            & $t.Run | Out-Host
            $verify = Get-Field $t 'Verify'
            if ($verify -and -not [bool](& $verify | Select-Object -Last 1)) {
                throw "$Phase/${name}: verify failed"
            }
            Add-State $Ctx $t.State
        } catch {
            $Ctx.Errors[$name] = $_.Exception.Message
            throw                              # fail fast
        }
    }
}

function Invoke-Preflight ($Ctx) {
    $Ctx.Step  = 'Preflight'
    $Ctx.State = [State]::None
    Invoke-Checks $Ctx 'Preflight'
    Assert-State $Ctx 'Preflight' (Get-PhaseMask $Ctx 'Preflight' -Checks)
}

function Invoke-Prepare {
    [CmdletBinding(SupportsShouldProcess)] param($Ctx)
    $Ctx.Step = 'Prepare'
    Invoke-TaskList $Ctx 'Prepare'
    if ($WhatIfPreference) { return }
    Invoke-Checks $Ctx 'Prepare'
    Assert-State $Ctx 'Prepare' (Get-PhaseMask $Ctx 'Prepare' -Checks -Tasks)
}

function Invoke-Execute {
    [CmdletBinding(SupportsShouldProcess)] param($Ctx)
    $Ctx.Step = 'Execute'
    $failure = $null
    try { Invoke-TaskList $Ctx 'Execute' } catch { $failure = $_ }
    if ($WhatIfPreference) { return }
    $Ctx.Step = 'Post'
    Invoke-Checks $Ctx 'Post'                     # always, also after a failed task
    if ($failure) { $Ctx.Step = 'Execute'; throw $failure }
    Assert-State $Ctx 'Post' (Get-PhaseMask $Ctx 'Post' -Checks)
}

function Write-StateReport ($Ctx, [string]$Title, [string[]]$Phases) {
    if ($Ctx.Json) { return }
    Write-Host ("`n=== {0,-9} mask=0x{1:X4} ===" -f $Title, [long]$Ctx.State) -ForegroundColor Cyan
    foreach ($phase in $Phases) {
        $items = @($Ctx.Tasks | Where-Object Phase -eq $phase) + @($Ctx.Checks | Where-Object Phase -eq $phase)
        foreach ($i in $items) {
            $name   = $i.State.ToString()
            $isTask = [bool]$i.PSObject.Properties['Run']
            $kind   = if ($isTask) { 'task ' } else { 'check' }
            if (Test-State $Ctx $i.State)              { $tag = '[ OK ]'; $col = 'Green';    $msg = '' }
            elseif ($Ctx.Errors.ContainsKey($name))    { $tag = '[ERR ]'; $col = 'Red';      $msg = $Ctx.Errors[$name] }
            elseif ($isTask)                           { $tag = '[ -- ]'; $col = 'DarkGray'; $msg = 'not run' }
            elseif (Get-Field $i 'Optional' $false)    { $tag = '[WARN]'; $col = 'Yellow';   $msg = Get-Field $i 'Hint' '' }
            else                                       { $tag = '[FAIL]'; $col = 'Red';      $msg = Get-Field $i 'Hint' '' }
            Write-Host ("  {0} {1} {2,-20} {3}" -f $tag, $kind, $name, $msg) -ForegroundColor $col
        }
    }
}

function Invoke-Rollback ($Ctx) {
    $complete = $true
    for ($i = $Ctx.Done.Count - 1; $i -ge 0; $i--) {      # newest first
        $t    = $Ctx.Done[$i]
        $name = $t.State.ToString()
        $undo = Get-Field $t 'Undo'
        if (-not $undo) { $Ctx.Rollback[$name] = 'KEEP'; continue }
        try {
            & $undo | Out-Host
            Remove-State $Ctx $t.State
            $Ctx.Rollback[$name] = 'UNDONE'
        } catch {
            $Ctx.Rollback[$name] = "FAILED: $($_.Exception.Message)"
            $complete = $false                              # keep rolling back the rest
        }
    }
    $Ctx.Done.Clear()
    $complete
}

function Invoke-Commit ($Ctx) {
    foreach ($t in $Ctx.Done) {
        $commit = Get-Field $t 'Commit'
        if (-not $commit) { continue }
        try   { & $commit | Out-Host }
        catch { $Ctx.Errors["$($t.State)/commit"] = $_.Exception.Message }   # backup stays, result is fine
    }
    $Ctx.Done.Clear()
}

function Write-RollbackReport ($Ctx) {
    if ($Ctx.Json -or $Ctx.Rollback.Count -eq 0) { return }
    Write-Host ("`n=== Rollback  mask=0x{0:X4} ===" -f [long]$Ctx.State) -ForegroundColor Magenta
    foreach ($r in $Ctx.Rollback.GetEnumerator()) {
        switch -Wildcard ($r.Value) {
            'UNDONE'  { Write-Host ("  [UNDO] task  {0,-20} reverted" -f $r.Key) -ForegroundColor Green }
            'KEEP'    { Write-Host ("  [KEEP] task  {0,-20} no Undo, change stays" -f $r.Key) -ForegroundColor Yellow }
            'FAILED*' { Write-Host ("  [ERR ] task  {0,-20} {1}" -f $r.Key, $r.Value) -ForegroundColor Red }
        }
    }
}

function Invoke-Main {
    [CmdletBinding(SupportsShouldProcess)] param($Ctx, [switch]$PreflightOnly, [switch]$NoRollback)
    try {
        try { Invoke-Preflight $Ctx } finally { Write-StateReport $Ctx 'Preflight' @('Preflight') }
        if ($PreflightOnly) { return }
        try { Invoke-Prepare $Ctx }   finally { Write-StateReport $Ctx 'Prepare' @('Prepare') }
        try { Invoke-Execute $Ctx }   finally { Write-StateReport $Ctx 'Execute' @('Execute', 'Post') }
        if ($WhatIfPreference) { return }
        Invoke-Commit $Ctx
        if (-not $Ctx.Json) { Write-Host "`n  ALL GREEN" -ForegroundColor Green }
    } catch {
        $Ctx.ExitCode = @{ Preflight = 10; Prepare = 20; Execute = 30; Post = 40 }[$Ctx.Step]
        $Ctx.Errors['_step'] = $_.Exception.Message
        if (-not $Ctx.Json) { Write-Host ("`n  {0} FAILED: {1}" -f $Ctx.Step, $_.Exception.Message) -ForegroundColor Red }
        if ($Ctx.Done.Count -gt 0 -and -not $NoRollback -and -not $WhatIfPreference) {
            if (-not (Invoke-Rollback $Ctx)) { $Ctx.ExitCode += 5 }
            Write-RollbackReport $Ctx
        }
    } finally {
        if ($Ctx.Json) {
            [pscustomobject]@{
                step     = $Ctx.Step
                exitCode = $Ctx.ExitCode
                mask     = [long]$Ctx.State
                states   = $Ctx.State.ToString()
                errors   = $Ctx.Errors
                rollback = $Ctx.Rollback
            } | ConvertTo-Json -Compress
        }
    }
}

# Dot-sourcing (tests) only loads the functions; running the file executes.
if ($MyInvocation.InvocationName -ne '.') {
    $ctx = New-ScriptContext
    $ctx.Json = $Json.IsPresent
    Invoke-Main $ctx -PreflightOnly:$PreflightOnly -NoRollback:$NoRollback
    exit $ctx.ExitCode
}
