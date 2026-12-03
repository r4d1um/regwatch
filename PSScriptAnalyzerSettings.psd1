# SPDX-License-Identifier: MIT
# PSScriptAnalyzer settings for every script in this repository.
# Every excluded rule says why; keep it that way when adding one.
@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # The coloured [ OK ]/[FAIL] report is the point of the console output; it is also
        # captured by Start-Transcript, and -Json switches it off for machine use.
        'PSAvoidUsingWriteHost'

        # The engine's step wrappers (Invoke-Prepare, Invoke-Execute, Invoke-Main and the
        # script itself) declare SupportsShouldProcess only to pass -WhatIf on; the actual
        # ShouldProcess call is made once per task in Invoke-TaskList.
        'PSShouldProcess'

        # New-ScriptContext only builds the check/task lists, and the engine's state helpers
        # (Add-State, Remove-State) change an in-memory bitmask; nothing on the system.
        # Real changes happen only in tasks, which Invoke-TaskList gates with ShouldProcess.
        'PSUseShouldProcessForStateChangingFunctions'

        # Plural nouns read better for functions that return lists (Invoke-Checks).
        'PSUseSingularNouns'
    )
}
