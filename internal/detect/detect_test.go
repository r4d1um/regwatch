// SPDX-License-Identifier: MIT

package detect

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)

func at(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }

func defaults(t *testing.T) *Matcher {
	t.Helper()
	m, err := NewMatcher(DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDefaultRules(t *testing.T) {
	m := defaults(t)
	cases := []struct {
		p    Process
		want string // rule name, "" = no match
	}{
		{Process{Image: `C:\Users\ops\Downloads\WidgetSetup.exe`}, "setup-exe"},
		{Process{Image: `C:\Users\ops\Downloads\Widget-Installer-x64.EXE`}, "install-exe"},
		{Process{Image: `C:\setupfiles\tool.exe`}, ""},
		{Process{Image: `C:\Windows\System32\msiexec.exe`, CommandLine: `"C:\Windows\System32\msiexec.exe" /i "C:\dl\widget.msi" /qn`}, "msi-install"},
		{Process{Image: `C:\Windows\System32\msiexec.exe`, CommandLine: `msiexec.exe -x{0F6A1C34-6B1E-4E58-9C1D-2A51D8C1A001}`}, "msi-install"},
		{Process{Image: `C:\Windows\System32\msiexec.exe`, CommandLine: `C:\Windows\system32\msiexec.exe /V`}, "msi-server"},
		{Process{Image: `C:\Windows\System32\msiexec.exe`, CommandLine: `C:\Windows\System32\MsiExec.exe -Embedding 1A2B`}, ""},
		{Process{Image: `C:\Windows\servicing\TrustedInstaller.exe`}, "windows-servicing"},
		{Process{Image: `C:\Program Files\Contoso\unins000.exe`}, "inno-uninstaller"},
		{Process{Image: `C:\Users\ops\AppData\Local\Temp\is-AB12C.tmp\WidgetSetup.tmp`}, "inno-setup-stub"},
		{Process{Image: `C:\Users\ops\AppData\Local\Microsoft\WindowsApps\winget.exe`, CommandLine: `winget install Contoso.Widget`}, "winget"},
		{Process{Image: `C:\Users\ops\AppData\Local\Microsoft\WindowsApps\winget.exe`, CommandLine: `winget list`}, ""},
		{Process{Image: `C:\Program Files\Google\Chrome\Application\chrome.exe`}, "browser-chrome"},
	}
	for _, c := range cases {
		r, ok := m.Match(c.p)
		if got := map[bool]string{true: r.Name}[ok]; got != c.want {
			t.Errorf("%s %q: got %q want %q", c.p.Image, c.p.CommandLine, got, c.want)
		}
	}
}

func TestRuleValidation(t *testing.T) {
	bad := [][]Rule{
		{{Name: "no image", Enabled: true, Action: Track}},
		{{Name: "bad action", Enabled: true, Action: "watch", Image: "x.exe"}},
		{{Name: "bad regexp", Enabled: true, Action: Track, Image: "x.exe", CommandLine: "("}},
	}
	for _, rules := range bad {
		if _, err := NewMatcher(rules); err == nil {
			t.Errorf("%s: want error", rules[0].Name)
		}
	}
}

func TestCustomRuleAndParentAndDisabled(t *testing.T) {
	m, err := NewMatcher([]Rule{
		{Name: "off", Enabled: false, Action: Track, Image: "*.exe"},
		{Name: "tool-from-explorer", Enabled: true, Action: Track, Image: `C:\Tools\**\*.exe`, Parent: "explorer.exe"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Match(Process{Image: `C:\Tools\x\y.exe`, ParentImage: `C:\Windows\explorer.exe`}); !ok {
		t.Error("custom rule should match")
	}
	if _, ok := m.Match(Process{Image: `C:\Tools\x\y.exe`, ParentImage: `C:\Windows\System32\cmd.exe`}); ok {
		t.Error("parent filter ignored")
	}
}

func TestSessionLifecycle(t *testing.T) {
	tr := NewTracker(defaults(t), Config{Grace: 10 * time.Second, MaxDuration: time.Hour, EndWhen: EndTree})

	if d := tr.Start(Process{PID: 50, PPID: 4, Image: `C:\Windows\notepad.exe`}, at(0)); d.Begin || d.Joined {
		t.Fatal("unrelated process must not start a session")
	}
	d := tr.Start(Process{PID: 100, PPID: 1, Image: `C:\dl\WidgetSetup.exe`}, at(1))
	if !d.Begin || tr.Active() == nil {
		t.Fatalf("setup must begin a session: %+v", d)
	}
	// child of the installer
	if d := tr.Start(Process{PID: 101, PPID: 100, Image: `C:\Windows\System32\msiexec.exe`, CommandLine: "msiexec /i x.msi"}, at(2)); !d.Joined || d.Begin {
		t.Fatalf("child must join: %+v", d)
	}
	// MSI server is started by services.exe, joins by rule
	if d := tr.Start(Process{PID: 200, PPID: 600, Image: `C:\Windows\System32\msiexec.exe`, CommandLine: "msiexec.exe /V"}, at(3)); !d.Joined {
		t.Fatal("msi server must join")
	}
	// custom action server is a child of the MSI server
	if d := tr.Start(Process{PID: 201, PPID: 200, Image: `C:\Windows\System32\msiexec.exe`, CommandLine: "msiexec -Embedding A"}, at(4)); !d.Joined {
		t.Fatal("custom action server must join")
	}
	// browser opened at the end never joins, so it cannot keep the session open
	if d := tr.Start(Process{PID: 300, PPID: 100, Image: `C:\Program Files\Google\Chrome\Application\chrome.exe`}, at(5)); d.Joined {
		t.Fatal("ignored process must not join")
	}
	// unrelated process during the session
	if d := tr.Start(Process{PID: 400, PPID: 4, Image: `C:\Windows\notepad.exe`}, at(5)); d.Joined {
		t.Fatal("unrelated process must not join")
	}

	for _, pid := range []uint32{201, 101, 200} {
		tr.Stop(pid, at(20))
	}
	tr.Stop(400, at(20)) // not a member: no effect
	if s := tr.Tick(at(40)); s != nil {
		t.Fatal("setup still running")
	}
	tr.Stop(100, at(50))
	if s := tr.Tick(at(55)); s != nil {
		t.Fatal("grace period not over")
	}
	// a late child within the grace period resets the idle timer... but its
	// parent has exited, so it does not belong to the session.
	if d := tr.Start(Process{PID: 102, PPID: 100, Image: `C:\x\late.exe`}, at(56)); d.Joined {
		t.Fatal("child of an exited process must not join (PID may be reused)")
	}
	s := tr.Tick(at(60))
	if s == nil || s.EndNote != "all processes exited" || len(s.Members) != 4 || s.Rule != "setup-exe" {
		t.Fatalf("session not ended correctly: %+v", s)
	}
	if tr.Active() != nil {
		t.Fatal("session must be forgotten")
	}
}

func TestGraceResetByNewMember(t *testing.T) {
	tr := NewTracker(defaults(t), Config{Grace: 10 * time.Second, EndWhen: EndTree})
	tr.Start(Process{PID: 1, Image: `x\setup.exe`}, at(0))
	tr.Stop(1, at(5))
	tr.Start(Process{PID: 2, Image: `C:\Windows\System32\msiexec.exe`, CommandLine: "/V"}, at(10))
	if s := tr.Tick(at(30)); s != nil {
		t.Fatal("running msi server must keep the session open")
	}
	tr.Stop(2, at(31))
	if s := tr.Tick(at(41)); s == nil {
		t.Fatal("should end 10 s after the last exit")
	}
}

func TestEndWhenRootsAndMaxDuration(t *testing.T) {
	tr := NewTracker(defaults(t), Config{Grace: time.Second, EndWhen: EndRoots, MaxDuration: time.Minute})
	tr.Start(Process{PID: 1, Image: `x\setup.exe`}, at(0))
	tr.Start(Process{PID: 2, PPID: 1, Image: `C:\Program Files\Contoso\tray.exe`}, at(1))
	tr.Stop(1, at(2))
	if s := tr.Tick(at(3)); s == nil || s.EndNote != "all matched processes exited" {
		t.Fatalf("roots mode should end although tray.exe runs: %+v", s)
	}

	tr = NewTracker(defaults(t), Config{Grace: time.Second, EndWhen: EndTree, MaxDuration: time.Minute})
	tr.Start(Process{PID: 1, Image: `x\setup.exe`}, at(0))
	if s := tr.Tick(at(59)); s != nil {
		t.Fatal("too early")
	}
	if s := tr.Tick(at(60)); s == nil || s.EndNote != "maximum duration 1m0s reached" {
		t.Fatalf("max duration: %+v", s)
	}
}

func TestSecondInstallerJoinsAndAbort(t *testing.T) {
	tr := NewTracker(defaults(t), DefaultConfig())
	tr.Start(Process{PID: 1, Image: `x\setup.exe`}, at(0))
	if d := tr.Start(Process{PID: 9, Image: `y\other-installer.exe`}, at(1)); !d.Joined || d.Begin {
		t.Fatalf("second installer must join, not begin: %+v", d)
	}
	s := tr.Abort(at(2), "stopped by user")
	if s == nil || s.EndNote != "stopped by user" || tr.Abort(at(3), "x") != nil {
		t.Fatal("abort")
	}
}
