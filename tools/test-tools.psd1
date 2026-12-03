# SPDX-License-Identifier: MIT
# Pinned PowerShell test tools. CI caches .tools/ keyed on this file's hash,
# so changing a version here is what refreshes the cache.
@{
    Pester           = '5.7.1'
    PSScriptAnalyzer = '1.24.0'
}
