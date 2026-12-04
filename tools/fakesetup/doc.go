// SPDX-License-Identifier: MIT

// Command fakesetup is a tiny stand-in installer for the end-to-end test
// (cmd/regwatch/e2e_windows_test.go). Built as "contoso-widget-setup.exe" it
// matches the default "setup-exe" rule. It writes a known set of registry
// changes under RegWatchE2E keys, directly and through a child reg.exe, so
// the test can check the report against them:
//
//	HKLM\SOFTWARE\RegWatchE2E\Contoso Widget   key added with four values
//	HKLM\SOFTWARE\RegWatchE2E\Existing         Mode changed old -> new, Obsolete deleted
//	HKLM\SOFTWARE\RegWatchE2E\Child            added by the child reg.exe
//	HKCU\Software\RegWatchE2E\Settings         key added, Theme = dark
//
// With REGWATCH_E2E_FOLDERS set to a folder it also changes folders there:
//
//	Contoso Widget\widget.dll (1000 bytes), Contoso Widget\docs\readme.txt (10 bytes)
//	FromChild                                created by a child cmd.exe
//	Doomed                                   deleted with its content
//
// The test creates the Existing key and the Doomed folder before the run.
// Windows only.
package main
