// SPDX-License-Identifier: MIT

package hivetest

import "time"

// SampleSID is a made-up user SID used by the sample scenario.
const SampleSID = "S-1-5-21-1111111111-2222222222-3333333333-1001"

// HivePair is one hive before and after a sample install.
type HivePair struct {
	Mount  string
	File   string // base file name, e.g. SOFTWARE.hiv
	Before *Key
	After  *Key
}

// InstallScenario returns SOFTWARE, SYSTEM and a user hive as they would look
// before and after installing a made-up product ("Contoso Widget 2.1"),
// mixed with typical background noise from Windows.
func InstallScenario() []HivePair {
	t0 := time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	t1 := t0.Add(95 * time.Second)

	// ---------- SOFTWARE ----------
	sw := K("ROOT",
		K("Classes", K(".txt", SZ("", "txtfile"))),
		K("Contoso",
			K("WidgetBeta", SZ("Version", "2.0-beta"), DWORD("Channel", 3)),
		),
		K("Microsoft",
			K("Cryptography", K("RNG", Binary("Seed", []byte{1, 2, 3, 4, 5, 6, 7, 8}))),
			K("Windows",
				K("CurrentVersion",
					K("Run",
						SZ("SecurityHealth", `%windir%\system32\SecurityHealthSystray.exe`),
						SZ("ContosoUpdaterOld", `"C:\Program Files\Contoso\old\upd.exe" /silent`)),
					K("SharedDLLs", DWORD(`C:\Program Files\Common Files\Contoso\core.dll`, 1)),
					K("Uninstall"),
				),
			),
			K("Windows Defender", K("Signature Updates", QWORD("SignaturesLastUpdated", 0x01DC0000AAAA0000))),
		),
	)
	swAfter := sw.Clone()
	swAfter.Find("Contoso").DeleteSubkey("WidgetBeta")
	swAfter.Find("Contoso").Subkeys = append(swAfter.Find("Contoso").Subkeys,
		K("Widget",
			SZ("InstallDir", `C:\Program Files\Contoso\Widget`),
			SZ("Version", "2.1.0"),
			DWORD("Telemetry", 0),
			K("Plugins", Multi("Enabled", "pdf", "csv")),
		))
	swAfter.Find(`Classes`).Subkeys = append(swAfter.Find(`Classes`).Subkeys,
		K(".wdg", SZ("", "Contoso.Widget.Document")),
		K("Contoso.Widget.Document", SZ("", "Widget Document"),
			K("shell", K("open", K("command", SZ("", `"C:\Program Files\Contoso\Widget\widget.exe" "%1"`))))))
	run := swAfter.Find(`Microsoft\Windows\CurrentVersion\Run`)
	run.DeleteValue("ContosoUpdaterOld")
	run.SetValue(SZ("ContosoWidgetTray", `"C:\Program Files\Contoso\Widget\tray.exe"`))
	swAfter.Find(`Microsoft\Windows\CurrentVersion\SharedDLLs`).SetValue(DWORD(`C:\Program Files\Common Files\Contoso\core.dll`, 2))
	swAfter.Find(`Microsoft\Windows\CurrentVersion\Uninstall`).Subkeys = []*Key{
		K("{0F6A1C34-6B1E-4E58-9C1D-2A51D8C1A001}",
			SZ("DisplayName", "Contoso Widget"),
			SZ("DisplayVersion", "2.1.0"),
			SZ("Publisher", "Contoso Ltd."),
			ExpandSZ("UninstallString", `MsiExec.exe /X{0F6A1C34-6B1E-4E58-9C1D-2A51D8C1A001}`),
			DWORD("EstimatedSize", 48213)),
	}
	swAfter.Find(`Microsoft\Cryptography\RNG`).SetValue(Binary("Seed", []byte{9, 9, 9, 9, 9, 9, 9, 9}))
	swAfter.Find(`Microsoft\Windows Defender\Signature Updates`).SetValue(QWORD("SignaturesLastUpdated", 0x01DC0000BBBB0000))
	swAfter.Find("Microsoft").Subkeys = append(swAfter.Find("Microsoft").Subkeys,
		K("Tracing", K("widget-setup_RASAPI32", DWORD("EnableFileTracing", 0))))
	stamp(swAfter, t1)

	// ---------- SYSTEM ----------
	sys := K("ROOT",
		K("ControlSet001",
			K("Control", K("Session Manager", K("Environment",
				ExpandSZ("Path", `%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem;C:\Program Files\Git\cmd`),
				ExpandSZ("PATHEXT", ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.MSC"),
				SZ("OS", "Windows_NT")))),
			K("Services",
				K("bam", K("State", K("UserSettings", K(SampleSID, Binary(`\Device\HarddiskVolume3\Windows\explorer.exe`, []byte{1, 0, 0, 0, 0, 0, 0, 0}))))),
				K("Tcpip", K("Parameters", K("Interfaces", K("{aaaaaaaa-1111-2222-3333-444444444444}",
					DWORD("LeaseObtainedTime", 1777000000), SZ("DhcpIPAddress", "192.168.1.23"))))),
			),
		),
		K("Select", DWORD("Current", 1)),
	)
	sysAfter := sys.Clone()
	sysAfter.Find(`ControlSet001\Services`).Subkeys = append(sysAfter.Find(`ControlSet001\Services`).Subkeys,
		K("ContosoWidgetSvc",
			ExpandSZ("ImagePath", `"C:\Program Files\Contoso\Widget\widgetsvc.exe"`),
			DWORD("Start", 2), DWORD("Type", 16), SZ("ObjectName", "LocalSystem"),
			SZ("DisplayName", "Contoso Widget Service")))
	sysAfter.Find(`ControlSet001\Services\bam\State\UserSettings\` + SampleSID).SetValue(
		Binary(`\Device\HarddiskVolume3\Users\ops\Downloads\WidgetSetup.exe`, []byte{2, 0, 0, 0, 0, 0, 0, 0}))
	sysAfter.Find(`ControlSet001\Services\Tcpip\Parameters\Interfaces\{aaaaaaaa-1111-2222-3333-444444444444}`).SetValue(
		DWORD("LeaseObtainedTime", 1777000090))
	env := sysAfter.Find(`ControlSet001\Control\Session Manager\Environment`)
	env.SetValue(ExpandSZ("Path", `%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem;C:\Program Files\Git\cmd;C:\Program Files\Contoso\Widget\bin`))
	env.SetValue(SZ("CONTOSO_HOME", `C:\Program Files\Contoso\Widget`))
	stamp(sysAfter, t1)

	// ---------- user hive ----------
	usr := K("ROOT",
		K("Environment",
			ExpandSZ("Path", `%USERPROFILE%\AppData\Local\Microsoft\WindowsApps;`),
			ExpandSZ("TEMP", `%USERPROFILE%\AppData\Local\Temp`),
			SZ("WIDGET_BETA_HOME", `C:\Program Files\Contoso\WidgetBeta`)),
		K("Software",
			K("Microsoft", K("Windows", K("CurrentVersion", K("Explorer", K("UserAssist",
				K("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", K("Count", Binary("HRZR_PGYFRFFVBA", make([]byte, 16)))))))))),
	)
	usrAfter := usr.Clone()
	usrAfter.Find(`Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count`).SetValue(
		Binary("HRZR_PGYFRFFVBA", append([]byte{1}, make([]byte, 15)...)))
	usrAfter.Find("Software").Subkeys = append(usrAfter.Find("Software").Subkeys,
		K("Contoso", K("Widget", K("Settings", DWORD("FirstRun", 1), SZ("Language", "en-US")))))
	uenv := usrAfter.Find("Environment")
	uenv.SetValue(ExpandSZ("Path", `%LOCALAPPDATA%\Contoso\Widget\cli;%USERPROFILE%\AppData\Local\Microsoft\WindowsApps;`))
	uenv.DeleteValue("WIDGET_BETA_HOME")
	stamp(usrAfter, t1)

	return []HivePair{
		{Mount: `HKLM\SOFTWARE`, File: "SOFTWARE.hiv", Before: sw, After: swAfter},
		{Mount: `HKLM\SYSTEM`, File: "SYSTEM.hiv", Before: sys, After: sysAfter},
		{Mount: `HKU\` + SampleSID, File: "NTUSER.hiv", Before: usr, After: usrAfter},
	}
}

// stamp sets LastWrite on every key that has none yet.
func stamp(k *Key, t time.Time) {
	if k.LastWrite.IsZero() {
		k.LastWrite = t
	}
	for _, s := range k.Subkeys {
		stamp(s, t)
	}
}
