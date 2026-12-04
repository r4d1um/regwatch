// SPDX-License-Identifier: MIT

package report

import (
	"fmt"
	"strings"
)

// CleanupScript returns cleanup.ps1: a PowerShell script that moves the
// folders the session created (noise left out) to the Recycle Bin. It only
// shows what it would do unless run with -Apply, and it skips folders that
// are gone, have become links, or whose content changed since the report
// (file count or size; -Force overrides that). RegWatch never runs it.
//
// The script is UTF-8 with a byte order mark, so Windows PowerShell 5.1
// reads paths with non-ASCII characters correctly; everything apart from
// the paths is ASCII.
func CleanupScript(r *Report) []byte {
	var b strings.Builder
	b.WriteString("\ufeff")
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\r\n", args...) }
	w("# regwatch cleanup script")
	rule := r.Session.Rule
	if rule == "" {
		rule = "manual diff"
	}
	w("# Session %s (%s), %s - %s, regwatch %s", r.Session.ID, rule,
		r.Session.Started.UTC().Format("2006-01-02 15:04:05Z"), r.Session.Ended.UTC().Format("2006-01-02 15:04:05Z"), r.Version)
	w("#")
	w("# Removes the folders this session created (folders matching a noise rule")
	w("# are left alone). Review the list below first. By default the script only")
	w("# shows what it would do:")
	w("#   powershell -ExecutionPolicy Bypass -File cleanup.ps1          # dry run")
	w("#   powershell -ExecutionPolicy Bypass -File cleanup.ps1 -Apply   # move to the Recycle Bin")
	w("# A folder is skipped when it is gone, when it is now a link (junction or")
	w("# symbolic link), or when its content changed since the report (number of")
	w("# files or their size); -Force removes changed folders too. Folders in")
	w("# Program Files or ProgramData need an elevated PowerShell. Registry")
	w("# changes are undone separately with undo.reg.")
	w("[CmdletBinding()]")
	w("param([switch]$Apply, [switch]$Force)")
	w("Set-StrictMode -Version 2")
	w("$ErrorActionPreference = 'Stop'")
	w("")
	w("$folders = @(")
	fs := r.CleanupFolders()
	for i, f := range fs {
		sep := ","
		if i == len(fs)-1 {
			sep = ""
		}
		w("    @{ Path = %s; Files = %d; Bytes = %d }%s", psQuote(f.Path), f.Files, f.Bytes, sep)
	}
	w(")")
	b.WriteString(strings.ReplaceAll(cleanupBody, "\n", "\r\n"))
	return []byte(b.String())
}

// psQuote writes a single-quoted PowerShell string. Besides the ASCII
// apostrophe PowerShell also ends such strings at typographic single
// quotes, so every one of them is doubled.
func psQuote(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '\u2018', '\u2019', '\u201a', '\u201b':
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

const cleanupBody = `
if ($folders.Count -eq 0) {
    Write-Output 'This session created no folders outside the noise rules. Nothing to do.'
    exit 0
}
if (-not [Environment]::Is64BitProcess) {
    throw 'Run this script in 64-bit PowerShell.'
}

Add-Type -Namespace RegWatch -Name Shell -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct SHFILEOPSTRUCT {
    public IntPtr hwnd; public uint wFunc; public string pFrom; public string pTo;
    public ushort fFlags; public bool fAnyOperationsAborted; public IntPtr hNameMappings; public string lpszProgressTitle;
}
[DllImport("shell32.dll", CharSet = CharSet.Unicode)]
public static extern int SHFileOperation(ref SHFILEOPSTRUCT op);
'@

# Counts files and bytes the way regwatch did: everything below the folder,
# links to folders not followed, unreadable folders left out.
function Measure-Folder([string]$Path) {
    $files = 0
    $bytes = [long]0
    $stack = New-Object System.Collections.Stack
    $stack.Push((New-Object System.IO.DirectoryInfo $Path))
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try { $items = $dir.GetFileSystemInfos() } catch { continue }
        foreach ($item in $items) {
            if ($item -is [System.IO.DirectoryInfo]) {
                if (-not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { $stack.Push($item) }
            } else {
                $files++
                $bytes += $item.Length
            }
        }
    }
    [pscustomobject]@{ Files = $files; Bytes = $bytes }
}

function Format-Size([long]$Bytes) {
    if ($Bytes -ge 1GB) { return '{0:N1} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N1} MB' -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return '{0:N1} KB' -f ($Bytes / 1KB) }
    return "$Bytes bytes"
}

# Folders that must never be removed, whatever a report says.
function Test-Protected([string]$Path) {
    $p = $Path.TrimEnd('\')
    if ($p.Length -le 3) { return $true }
    $protected = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432,
        $env:ProgramData, $env:PUBLIC, (Join-Path $env:SystemDrive 'Users')) | Where-Object { $_ }
    foreach ($x in $protected) {
        if ($p -ieq $x.TrimEnd('\')) { return $true }
    }
    # user profile folders (C:\Users\<name>)
    $parent = Split-Path -Parent $p
    return ($parent -and $parent.TrimEnd('\') -ieq (Join-Path $env:SystemDrive 'Users'))
}

function Remove-ToRecycleBin([string]$Path) {
    $op = New-Object RegWatch.Shell+SHFILEOPSTRUCT
    $op.wFunc = 3                 # FO_DELETE
    $op.pFrom = $Path + [char]0   # list of paths ends with a second NUL
    $op.fFlags = 0x0454           # FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    $rc = [RegWatch.Shell]::SHFileOperation([ref]$op)
    if ($rc -ne 0 -or $op.fAnyOperationsAborted) { throw ('SHFileOperation failed with code 0x{0:X}' -f $rc) }
    if (Test-Path -LiteralPath $Path) { throw 'the folder still exists (files in use?)' }
}

$would = 0; $removed = 0; $skipped = 0; $failed = 0
foreach ($f in $folders) {
    $path = $f.Path
    if (Test-Protected $path) {
        Write-Output "[skipped] $path - protected system or profile folder"; $skipped++; continue
    }
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if (-not $item) {
        Write-Output "[gone]    $path"; continue
    }
    if (-not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        Write-Output "[skipped] $path - no longer a plain folder (link or file)"; $skipped++; continue
    }
    $now = Measure-Folder $path
    $size = "$($now.Files) files, $(Format-Size $now.Bytes)"
    if (($now.Files -ne $f.Files -or $now.Bytes -ne $f.Bytes) -and -not $Force) {
        Write-Output ("[skipped] $path - changed since the report (then {0} files, {1}; now {2}); use -Force to remove it anyway" -f $f.Files, (Format-Size $f.Bytes), $size)
        $skipped++; continue
    }
    if (-not $Apply) {
        Write-Output "[would remove] $path ($size)"; $would++; continue
    }
    try {
        Remove-ToRecycleBin $path
        Write-Output "[removed] $path ($size) - in the Recycle Bin"; $removed++
    } catch {
        Write-Output "[failed]  $path - $($_.Exception.Message)"; $failed++
    }
}

if (-not $Apply) {
    Write-Output ''
    Write-Output "Dry run: nothing was changed. Run again with -Apply to move $would folder(s) to the Recycle Bin."
} else {
    Write-Output ''
    Write-Output "$removed removed, $skipped skipped, $failed failed."
}
if ($failed -gt 0) { exit 1 }
exit 0
`
