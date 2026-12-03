# SPDX-License-Identifier: MIT
# Engine tests run with fake checks and tasks; config tests check the real lists.
BeforeAll {
    . "$PSScriptRoot/../Install-RegWatch.ps1" -Binary (Join-Path ([IO.Path]::GetTempPath()) 'no-such-regwatch.exe')

    function New-FakeCheck ([State]$State, [string]$Phase, [bool]$Pass, [switch]$Optional, [switch]$Throws) {
        $box = @{ Pass = $Pass; Calls = 0 }
        [pscustomobject]@{
            State = $State; Phase = $Phase; Optional = $Optional.IsPresent; Hint = "fake $State"; Box = $box
            Test  = if ($Throws) { { throw 'boom' } } else { { $box.Calls++; $box.Pass }.GetNewClosure() }
        }
    }

    function New-FakeTask ([State]$State, [string]$Phase, [State]$Requires = 'None', [switch]$Fails,
                           [switch]$Undoable, [switch]$UndoFails, [switch]$Committable, $Log) {
        $box      = @{ Runs = 0; Undos = 0; Commits = 0 }
        $fail     = $Fails.IsPresent
        $undoFail = $UndoFails.IsPresent
        $name     = "$State"
        $undo     = $null
        $commit   = $null
        if ($Undoable -or $UndoFails) {
            $undo = { $box.Undos++; if ($null -ne $Log) { $Log.Add("undo $name") }; if ($undoFail) { throw "undo fail $name" } }.GetNewClosure()
        }
        if ($Committable) { $commit = { $box.Commits++ }.GetNewClosure() }
        [pscustomobject]@{
            State = $State; Phase = $Phase; Requires = $Requires; Box = $box; Undo = $undo; Commit = $commit
            Run   = { $box.Runs++; if ($null -ne $Log) { $Log.Add($name) }; if ($fail) { throw "fail $name" } }.GetNewClosure()
        }
    }

    function New-FakeContext ([object[]]$Checks = @(), [object[]]$Tasks = @()) {
        $ctx = New-CheckContext -Checks $Checks -Tasks $Tasks
        $ctx.Json = $true          # keep test output quiet
        $ctx
    }
}

Describe 'Preflight' {
    It 'sets exactly the bits whose check passed and blocks on a missing one' {
        $ctx = New-FakeContext -Checks @(
            (New-FakeCheck BinaryExists Preflight $true), (New-FakeCheck DiskSpaceOk Preflight $false))
        { Invoke-Preflight $ctx } | Should -Throw '*Preflight blocked*DiskSpaceOk*'
        $ctx.State | Should -Be ([State]::BinaryExists)
    }
    It 'does not block on a failed optional check' {
        $ctx = New-FakeContext -Checks @(
            (New-FakeCheck BinaryExists Preflight $true), (New-FakeCheck IsAdmin Preflight $false -Optional))
        { Invoke-Preflight $ctx } | Should -Not -Throw
    }
    It 'records a throwing check as error' {
        $ctx = New-FakeContext -Checks @(New-FakeCheck BinaryExists Preflight $true -Throws)
        { Invoke-Preflight $ctx } | Should -Throw
        $ctx.Errors['BinaryExists'] | Should -Be 'boom'
    }
    It 'with -PreflightOnly runs no task and no later check' {
        $task = New-FakeTask DataDirReady Prepare
        $post = New-FakeCheck ServiceRunning Post $true
        $ctx  = New-FakeContext -Checks @((New-FakeCheck BinaryExists Preflight $true), $post) -Tasks @($task)
        $null = Invoke-Main $ctx -PreflightOnly
        $ctx.ExitCode   | Should -Be 0
        $task.Box.Runs  | Should -Be 0
        $post.Box.Calls | Should -Be 0
    }
}

Describe 'Prepare' {
    It 'runs the tasks first, then the Prepare checks' {
        $log  = [System.Collections.Generic.List[string]]::new()
        $chk  = New-FakeCheck InstallDirWritable Prepare $true
        $ctx  = New-FakeContext -Checks @($chk) -Tasks @(New-FakeTask DataDirReady Prepare -Log $log)
        Invoke-Prepare $ctx
        $log            | Should -Be @('DataDirReady')
        $chk.Box.Calls  | Should -Be 1
        $ctx.State      | Should -Be ([State]'DataDirReady, InstallDirWritable')
    }
    It 'refuses a task whose Requires mask is not set' {
        $task = New-FakeTask OldBinaryBackedUp Prepare -Requires DataDirReady
        $ctx  = New-FakeContext -Tasks @($task)
        { Invoke-Prepare $ctx } | Should -Throw '*OldBinaryBackedUp blocked*DataDirReady*'
        $task.Box.Runs | Should -Be 0
    }
    It 'a failing Prepare check stops before Execute (exit 20)' {
        $exec = New-FakeTask BinaryInstalled Execute
        $ctx  = New-FakeContext -Checks @(New-FakeCheck InstallDirWritable Prepare $false) -Tasks @($exec)
        $null = Invoke-Main $ctx
        $ctx.ExitCode  | Should -Be 20
        $exec.Box.Runs | Should -Be 0
    }
}

Describe 'Execute and Post' {
    It 'runs all Execute tasks in order, then the Post checks (exit 0)' {
        $log  = [System.Collections.Generic.List[string]]::new()
        $ctx  = New-FakeContext -Checks @(New-FakeCheck ServiceRunning Post $true) -Tasks @(
            (New-FakeTask DataDirReady Execute -Log $log), (New-FakeTask BinaryInstalled Execute -Log $log))
        $null = Invoke-Main $ctx
        $log          | Should -Be @('DataDirReady', 'BinaryInstalled')
        $ctx.ExitCode | Should -Be 0
    }
    It 'stops at a failing task but still runs the Post checks (exit 30)' {
        $next = New-FakeTask BinaryInstalled Execute
        $post = New-FakeCheck ServiceRunning Post $false
        $ctx  = New-FakeContext -Checks @($post) -Tasks @((New-FakeTask DataDirReady Execute -Fails), $next)
        $null = Invoke-Main $ctx
        $ctx.ExitCode   | Should -Be 30
        $next.Box.Runs  | Should -Be 0
        $post.Box.Calls | Should -Be 1
    }
    It 'a failing Post check gives exit 40' {
        $ctx  = New-FakeContext -Checks @(New-FakeCheck HealthOk Post $false) -Tasks @(New-FakeTask BinaryInstalled Execute)
        $null = Invoke-Main $ctx
        $ctx.ExitCode | Should -Be 40
    }
}

Describe 'Rollback and Commit' {
    It 'undoes every task that ran, newest first, including the failed one (exit 30)' {
        $log = [System.Collections.Generic.List[string]]::new()
        $ctx = New-FakeContext -Tasks @(
            (New-FakeTask DataDirReady Prepare -Undoable -Log $log),
            (New-FakeTask BinaryInstalled Execute -Undoable -Fails -Log $log))
        $null = Invoke-Main $ctx
        $log          | Should -Be @('DataDirReady', 'BinaryInstalled', 'undo BinaryInstalled', 'undo DataDirReady')
        $ctx.ExitCode | Should -Be 30
        $ctx.State    | Should -Be ([State]::None)
    }
    It 'does not undo a task that was blocked and never ran (exit 20)' {
        $blocked = New-FakeTask OldBinaryBackedUp Prepare -Requires DiskSpaceOk -Undoable
        $ctx  = New-FakeContext -Tasks @($blocked)
        $null = Invoke-Main $ctx
        $ctx.ExitCode      | Should -Be 20
        $blocked.Box.Undos | Should -Be 0
    }
    It 'a failed Post check rolls back too (exit 40)' {
        $t    = New-FakeTask BinaryInstalled Execute -Undoable
        $ctx  = New-FakeContext -Checks @(New-FakeCheck HealthOk Post $false) -Tasks @($t)
        $null = Invoke-Main $ctx
        $ctx.ExitCode | Should -Be 40
        $t.Box.Undos  | Should -Be 1
    }
    It 'keeps rolling back when an Undo fails and adds 5 to the exit code (35)' {
        $older = New-FakeTask DataDirReady Prepare -Undoable
        $ctx   = New-FakeContext -Tasks @($older, (New-FakeTask BinaryInstalled Execute -UndoFails -Fails))
        $null  = Invoke-Main $ctx
        $ctx.ExitCode                 | Should -Be 35
        $older.Box.Undos              | Should -Be 1
        $ctx.Rollback['BinaryInstalled'] | Should -BeLike 'FAILED*'
    }
    It 'marks a task without Undo as KEEP' {
        $ctx  = New-FakeContext -Tasks @((New-FakeTask DataDirReady Prepare), (New-FakeTask BinaryInstalled Execute -Fails))
        $null = Invoke-Main $ctx
        $ctx.Rollback['DataDirReady'] | Should -Be 'KEEP'
        $ctx.ExitCode                 | Should -Be 30
    }
    It 'with -NoRollback keeps all changes' {
        $t    = New-FakeTask DataDirReady Prepare -Undoable
        $ctx  = New-FakeContext -Tasks @($t, (New-FakeTask BinaryInstalled Execute -Fails))
        $null = Invoke-Main $ctx -NoRollback
        $t.Box.Undos | Should -Be 0
    }
    It 'runs Commit only when everything passed, and no Undo' {
        $t    = New-FakeTask OldBinaryBackedUp Prepare -Undoable -Committable
        $ctx  = New-FakeContext -Tasks @($t)
        $null = Invoke-Main $ctx
        $ctx.ExitCode  | Should -Be 0
        $t.Box.Commits | Should -Be 1
        $t.Box.Undos   | Should -Be 0
    }
}

Describe 'RegWatch install config' {
    BeforeAll {
        $script:real = New-ScriptContext
        $script:items = @($real.Checks) + @($real.Tasks)
    }
    It 'uses every state bit exactly once' {
        $used = $items | ForEach-Object { [long]$_.State }
        ($used | Sort-Object -Unique).Count | Should -Be $used.Count
        $all = [Enum]::GetValues([State]) | Where-Object { $_ -ne [State]::None }
        @($all).Count | Should -Be $used.Count
    }
    It 'puts checks and tasks only in valid phases' {
        foreach ($c in $real.Checks) { $c.Phase | Should -BeIn @('Preflight', 'Prepare', 'Post') }
        foreach ($t in $real.Tasks)  { $t.Phase | Should -BeIn @('Prepare', 'Execute') }
    }
    It 'gives every task that changes something an Undo (recovery settings go with the service)' {
        $noUndo = @($real.Tasks | Where-Object { -not (Get-Field $_ 'Undo') } | ForEach-Object { "$($_.State)" })
        $noUndo | Should -Be @('ServiceRecoverySet')
    }
    It 'requires only states that are set before the task runs' {
        $order = @('Preflight', 'Prepare', 'Execute')
        foreach ($t in $real.Tasks) {
            $req = [long](Get-Field $t 'Requires' ([State]::None))
            foreach ($i in $items) {
                if (($req -band [long]$i.State) -eq 0) { continue }
                $order.IndexOf($i.Phase) | Should -BeLessOrEqual $order.IndexOf($t.Phase) -Because "$($t.State) requires $($i.State)"
            }
        }
    }
    It 'stops in Preflight (exit 10) without a binary and changes nothing' {
        $missing = Join-Path ([IO.Path]::GetTempPath()) 'no-such-regwatch.exe'
        $data    = Join-Path ([IO.Path]::GetTempPath()) "regwatch-test-$PID"
        $hostExe = (Get-Process -Id $PID).Path   # same PowerShell as the test run (5.1 or 7)
        $out = & $hostExe -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot/../Install-RegWatch.ps1" -Binary $missing -DataDir $data -Json 2>$null
        $LASTEXITCODE | Should -Be 10
        $r = $out | Select-Object -Last 1 | ConvertFrom-Json
        $r.step | Should -Be 'Preflight'
        $r.states | Should -Not -Match 'BinaryExists'
        Test-Path $data | Should -BeFalse
    }
}
