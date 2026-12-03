#Requires -Version 5.1
# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
    Saves the pinned test modules into .tools/Modules (only those missing) and
    puts that folder first in PSModulePath, also for later GitHub Actions steps.
#>
[CmdletBinding()]
param([string]$Root = (Split-Path -Parent $PSScriptRoot))

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$pins    = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'test-tools.psd1')
$modules = Join-Path $Root '.tools/Modules'
New-Item -ItemType Directory -Path $modules -Force | Out-Null

foreach ($name in $pins.Keys) {
    $version = $pins[$name]
    if (Test-Path (Join-Path $modules "$name/$version")) {
        Write-Host "[ OK ] $name $version (cached)" -ForegroundColor Green
        continue
    }
    if ($PSVersionTable.PSVersion.Major -lt 6 -and -not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser | Out-Null
    }
    Save-Module -Name $name -RequiredVersion $version -Path $modules -Repository PSGallery -Force
    Write-Host "[SAVE] $name $version" -ForegroundColor Yellow
}

$sep = [IO.Path]::PathSeparator
$env:PSModulePath = $modules + $sep + $env:PSModulePath
if ($env:GITHUB_ENV) {
    Add-Content -Path $env:GITHUB_ENV -Value "PSModulePath=$env:PSModulePath" -Encoding utf8
}
