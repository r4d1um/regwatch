// SPDX-License-Identifier: MIT

package noise

// Defaults returns the built-in noise rules: places Windows itself writes to
// all the time, independent of any installer. They are a starting point; the
// UI lets users edit, disable or extend them.
func Defaults() []Rule {
	return []Rule{
		// SYSTEM hive
		{Name: "bam-usage", Key: `HKLM\SYSTEM\ControlSet*\Services\bam\**`},
		{Name: "dam-usage", Key: `HKLM\SYSTEM\ControlSet*\Services\dam\**`},
		{Name: "tcpip-dhcp-lease", Key: `HKLM\SYSTEM\ControlSet*\Services\Tcpip\Parameters\Interfaces\**`},
		{Name: "tcpip6-dhcp", Key: `HKLM\SYSTEM\ControlSet*\Services\Tcpip6\Parameters\**`, Value: "Dhcpv6*"},
		{Name: "w32time-secure-time", Key: `HKLM\SYSTEM\ControlSet*\Services\W32Time\SecureTimeLimits\**`},
		{Name: "appcompat-cache", Key: `HKLM\SYSTEM\ControlSet*\Control\Session Manager\AppCompatCache`},
		{Name: "network-list-signatures", Key: `HKLM\SYSTEM\ControlSet*\Services\NlaSvc\**`},
		{Name: "device-last-arrival", Key: `HKLM\SYSTEM\ControlSet*\Enum\**`, Value: "*Last*"},
		{Name: "rng-seed", Key: `HKLM\SYSTEM\RNG`},
		{Name: "event-log-stats", Key: `HKLM\SYSTEM\ControlSet*\Services\EventLog\**`, Value: "*Time*"},
		{Name: "shutdown-time", Key: `HKLM\SYSTEM\ControlSet*\Control\Windows`, Value: "ShutdownTime"},

		// SOFTWARE hive
		{Name: "crypto-rng-seed", Key: `HKLM\SOFTWARE\Microsoft\Cryptography\RNG`},
		{Name: "defender", Key: `HKLM\SOFTWARE\Microsoft\Windows Defender\**`},
		{Name: "windows-update", Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\**`},
		{Name: "update-orchestrator", Key: `HKLM\SOFTWARE\Microsoft\WindowsUpdate\**`},
		{Name: "diagnostics-telemetry", Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\**`},
		{Name: "prefetcher", Key: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Prefetcher\**`},
		{Name: "superfetch", Key: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Superfetch\**`},
		{Name: "ras-tracing", Key: `HKLM\SOFTWARE\Microsoft\Tracing\**`},
		{Name: "authroot-autoupdate", Key: `HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate`},
		{Name: "sqm-client", Key: `HKLM\SOFTWARE\Microsoft\SQMClient\**`},
		{Name: "reliability", Key: `HKLM\SOFTWARE\Microsoft\Reliability Analysis\**`},
		{Name: "tile-data", Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CloudStore\**`},
		{Name: "store-apps-state", Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\**`, Value: "*Time*"},
		{Name: "time-zone-dynamic", Key: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones\**`, Value: "*"},
		{Name: "profile-list-load-time", Key: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\**`, Value: "*LoadTime*"},

		// user hives (NTUSER.DAT mounted at HKU\<SID>, UsrClass.dat at HKU\<SID>_Classes)
		{Name: "explorer-userassist", Key: `HKU\*\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\**`},
		{Name: "explorer-recent-docs", Key: `HKU\*\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\**`},
		{Name: "explorer-dialogs-mru", Key: `HKU\*\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\**`},
		{Name: "explorer-feature-usage", Key: `HKU\*\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\**`},
		{Name: "explorer-session-info", Key: `HKU\*\Software\Microsoft\Windows\CurrentVersion\Explorer\SessionInfo\**`},
		{Name: "explorer-run-mru", Key: `HKU\*\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`},
		{Name: "explorer-typed-paths", Key: `HKU\*\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`},
		{Name: "shell-bags", Key: `HKU\*\Software\Microsoft\Windows\Shell\**`},
		{Name: "shell-bags-classes", Key: `HKU\*_Classes\Local Settings\Software\Microsoft\Windows\Shell\**`},
		{Name: "mui-cache", Key: `HKU\*_Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`},
		{Name: "search-history", Key: `HKU\*\Software\Microsoft\Windows\CurrentVersion\Search\**`},
		{Name: "content-delivery", Key: `HKU\*\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\**`},
		{Name: "ime-cache", Key: `HKU\*\Software\Microsoft\IME\**`},
		{Name: "user-tracing", Key: `HKU\*\Software\Microsoft\Tracing\**`},
		{Name: "app-compat-flags-store", Key: `HKU\*\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store`},
	}
}
