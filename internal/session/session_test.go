// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
	"github.com/r4d1um/regwatch/internal/filelog"
	"github.com/r4d1um/regwatch/internal/filelog/filelogtest"
	"github.com/r4d1um/regwatch/internal/folders"
	"github.com/r4d1um/regwatch/internal/folders/folderstest"
	"github.com/r4d1um/regwatch/internal/hive/hivetest"
	"github.com/r4d1um/regwatch/internal/noise"
	"github.com/r4d1um/regwatch/internal/proc"
	"github.com/r4d1um/regwatch/internal/reglog"
	"github.com/r4d1um/regwatch/internal/reglog/reglogtest"
	"github.com/r4d1um/regwatch/internal/report"
)

type fakeProc struct{ suspended, resumed int }

func (f *fakeProc) suspend(uint32) (proc.ResumeFunc, error) {
	f.suspended++
	return func() error { f.resumed++; return nil }, nil
}

var t0 = time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)

func newRunner(t *testing.T, fp *fakeProc, keep bool) (*Runner, string, string) {
	t.Helper()
	m, err := detect.NewMatcher(detect.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	f, err := noise.New(noise.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	reports, work := t.TempDir(), t.TempDir()
	r := New(Deps{
		Suspend:   fp.suspend,
		Saver:     hivetest.NewScenarioSaver(hivetest.InstallScenario()),
		Users:     func() ([]string, error) { return []string{hivetest.SampleSID}, nil },
		Log:       t.Logf,
		Version:   "test",
		ReportDir: reports,
		WorkDir:   work,
		KeepHives: keep,
	}, detect.NewTracker(m, detect.Config{Grace: 10 * time.Second, MaxDuration: time.Hour, EndWhen: detect.EndTree}), f)
	return r, reports, work
}

func TestInstallSessionEndToEnd(t *testing.T) {
	ctx := context.Background()
	fp := &fakeProc{}
	r, _, work := newRunner(t, fp, false)

	r.ProcessStarted(ctx, detect.Process{PID: 100, PPID: 1, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`}, t0)
	r.ProcessStarted(ctx, detect.Process{PID: 101, PPID: 100, Image: `C:\Windows\System32\msiexec.exe`, CommandLine: "msiexec /i widget.msi"}, t0.Add(time.Second))
	if fp.suspended != 1 || fp.resumed != 1 {
		t.Fatalf("suspend %d resume %d, want 1/1", fp.suspended, fp.resumed)
	}
	r.ProcessStopped(101, t0.Add(80*time.Second))
	r.ProcessStopped(100, t0.Add(85*time.Second))
	if dir, _ := r.Tick(ctx, t0.Add(90*time.Second)); dir != "" {
		t.Fatal("ended inside the grace period")
	}
	dir, err := r.Tick(ctx, t0.Add(95*time.Second))
	if err != nil || dir == "" {
		t.Fatalf("no report: %v", err)
	}

	var rep report.Report
	b, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Session.Rule != "setup-exe" || len(rep.Session.Processes) != 2 || len(rep.Hives) != 3 {
		t.Fatalf("session %+v hives %d", rep.Session, len(rep.Hives))
	}
	if rep.Summary.KeysAdded == 0 || rep.Filtered == 0 {
		t.Fatalf("summary %+v filtered %d", rep.Summary, rep.Filtered)
	}
	joined := strings.Join(rep.Warnings, "\n")
	if strings.Count(joined, "_Classes") != 1 || !strings.Contains(joined, "all processes exited") {
		t.Fatalf("warnings: %v", rep.Warnings)
	}
	undo, _ := os.ReadFile(filepath.Join(dir, "undo.reg"))
	if len(undo) < 100 {
		t.Fatal("undo.reg too small")
	}
	left, _ := filepath.Glob(filepath.Join(work, "*"))
	if len(left) != 0 {
		t.Fatalf("snapshots not cleaned up: %v", left)
	}
}

func TestKeepHivesAndStop(t *testing.T) {
	ctx := context.Background()
	r, _, work := newRunner(t, &fakeProc{}, true)
	r.ProcessStarted(ctx, detect.Process{PID: 7, Image: `x\setup.exe`}, t0)
	dir, err := r.Stop(ctx, t0.Add(time.Minute), "service stopping")
	if err != nil || dir == "" {
		t.Fatalf("stop: %v", err)
	}
	hives, _ := filepath.Glob(filepath.Join(work, "*", "*", "*.hiv"))
	if len(hives) != 6 { // 3 per side; the _Classes hive failed
		t.Fatalf("kept hives: %v", hives)
	}
	if d, _ := r.Stop(ctx, t0.Add(2*time.Minute), "again"); d != "" {
		t.Fatal("second stop must do nothing")
	}
}

func TestSuspendFailureIsAWarningNotAnAbort(t *testing.T) {
	ctx := context.Background()
	m, _ := detect.NewMatcher(detect.DefaultRules())
	f, _ := noise.New(nil)
	r := New(Deps{
		Suspend:   func(uint32) (proc.ResumeFunc, error) { return nil, errors.New("access denied") },
		Saver:     hivetest.NewScenarioSaver(hivetest.InstallScenario()),
		Users:     func() ([]string, error) { return nil, nil },
		ReportDir: t.TempDir(), WorkDir: t.TempDir(),
	}, detect.NewTracker(m, detect.DefaultConfig()), f)
	r.ProcessStarted(ctx, detect.Process{PID: 7, Image: `x\setup.exe`}, t0)
	dir, err := r.Stop(ctx, t0.Add(time.Minute), "stop")
	if err != nil || dir == "" {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	if !strings.Contains(string(b), "could not suspend") {
		t.Fatal("missing suspend warning")
	}
}

func TestFirstSnapshotFailureAbortsSession(t *testing.T) {
	ctx := context.Background()
	m, _ := detect.NewMatcher(detect.DefaultRules())
	f, _ := noise.New(nil)
	fp := &fakeProc{}
	r := New(Deps{
		Suspend:   fp.suspend,
		Saver:     hivetest.NewScenarioSaver(nil), // every save fails
		Users:     func() ([]string, error) { return nil, nil },
		ReportDir: t.TempDir(), WorkDir: t.TempDir(),
	}, detect.NewTracker(m, detect.DefaultConfig()), f)
	r.ProcessStarted(ctx, detect.Process{PID: 7, Image: `x\setup.exe`}, t0)
	if fp.resumed != 1 {
		t.Fatal("installer must be resumed even when the snapshot fails")
	}
	if d, _ := r.Stop(ctx, t0.Add(time.Minute), "stop"); d != "" {
		t.Fatal("no report without a first snapshot")
	}
}

// runScenario runs the demo session (same PIDs as reglogtest) with the
// given registry log settings and returns the report.
func runScenario(t *testing.T, enabled bool, start func() (RegistryLog, error)) report.Report {
	t.Helper()
	return runScenarioWith(t, func(r *Runner) { r.deps.RegistryLog, r.deps.StartRegistryLog = enabled, start })
}

// runScenarioWith runs the demo session after setup changed the runner.
func runScenarioWith(t *testing.T, setup func(r *Runner)) report.Report {
	t.Helper()
	ctx := context.Background()
	fp := &fakeProc{}
	r, _, _ := newRunner(t, fp, false)
	setup(r)
	ev := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	r.ProcessStarted(ctx, detect.Process{PID: reglogtest.PIDSetup, PPID: 3312, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`}, ev(0))
	r.ProcessStarted(ctx, detect.Process{PID: reglogtest.PIDMsiClient, PPID: reglogtest.PIDSetup, Image: `C:\Windows\System32\msiexec.exe`,
		CommandLine: `msiexec.exe /i widget.msi`}, ev(3))
	r.ProcessStarted(ctx, detect.Process{PID: reglogtest.PIDLateWriter, PPID: 700, Image: `C:\Windows\System32\msiexec.exe`,
		CommandLine: `C:\Windows\system32\msiexec.exe /V`}, ev(4))
	r.ProcessStarted(ctx, detect.Process{PID: reglogtest.PIDMsiServer, PPID: reglogtest.PIDLateWriter, Image: `C:\Windows\System32\msiexec.exe`,
		CommandLine: `MsiExec.exe -Embedding 6F1A0C`}, ev(20))
	r.ProcessStopped(reglogtest.PIDMsiServer, ev(40))
	r.ProcessStopped(reglogtest.PIDMsiClient, ev(70))
	r.ProcessStopped(reglogtest.PIDSetup, ev(72))
	r.ProcessStopped(reglogtest.PIDLateWriter, ev(80))
	dir, err := r.Tick(ctx, ev(95))
	if err != nil || dir == "" {
		t.Fatalf("no report: %v", err)
	}
	var rep report.Report
	b, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

func writers(rep report.Report, key, value string) string {
	for _, list := range [][]report.Change{rep.Changes, rep.Noise} {
		for _, c := range list {
			v := ""
			if c.Value != nil {
				v = *c.Value
			}
			if strings.EqualFold(c.Key, key) && v == value {
				var out []string
				for _, w := range c.Writers {
					s := fmt.Sprintf("%d x%d", w.PID, w.Count)
					if w.Partial {
						s += " partial"
					}
					out = append(out, s)
				}
				return strings.Join(out, ",")
			}
		}
	}
	return "missing change"
}

func TestRegistryLogAttribution(t *testing.T) {
	src := reglogtest.Source{Events: reglogtest.InstallScenario(t0), Lost: 2}
	rep := runScenario(t, true, func() (RegistryLog, error) { return reglog.Start(src.New(), time.Second) })

	sw := `HKLM\SOFTWARE\`
	cases := []struct{ key, value, want string }{
		{sw + `Contoso\Widget`, "", "4120 x1"},           // key added
		{sw + `Contoso\Widget`, "InstallDir", "4120 x1"}, // nested value
		{sw + `Contoso\Widget`, "Version", "4120 x2"},    // twice; the reused PID 5040 at 90 s is not counted
		{sw + `Contoso\WidgetBeta`, "", "4120 x1"},       // key deleted
		{sw + `Microsoft\Windows\CurrentVersion\SharedDLLs`, `C:\Program Files\Common Files\Contoso\core.dll`, "4120 x1 partial"},
		{sw + `Microsoft\Windows\CurrentVersion\Run`, "ContosoWidgetTray", "5040 x1"}, // replayed: 5040 joined after writing
		{sw + `Microsoft\Windows\CurrentVersion\Run`, "ContosoUpdaterOld", "5040 x1"},
		{sw + `Classes\Contoso.Widget.Document\shell\open\command`, "", "4188 x1"},
		{`HKLM\SYSTEM\ControlSet001\Services\ContosoWidgetSvc`, "", "5040 x1"},
		{`HKU\` + hivetest.SampleSID + `\Software\Contoso`, "", "4120 x1"},
		{`HKU\` + hivetest.SampleSID + `\Software\Contoso\Widget\Settings`, "Language", "4120 x1"},
		{sw + `Microsoft\Cryptography\RNG`, "Seed", ""}, // noise by a process outside the session
	}
	for _, c := range cases {
		if got := writers(rep, c.key, c.value); got != c.want {
			t.Errorf("%s [%s]: writers %q, want %q", c.key, c.value, got, c.want)
		}
	}
	l := rep.RegistryLog
	if l == nil {
		t.Fatal("no registry_log in the report")
	}
	var unmatched []string
	for _, u := range l.Unmatched {
		unmatched = append(unmatched, u.Op+" "+*u.Value)
	}
	if strings.Join(unmatched, ",") != "set_value Cache,delete_value Cache" {
		t.Errorf("unmatched = %v", unmatched)
	}
	if l.EventsLost != 2 || l.Unresolved != 0 || l.Attributed != l.Writes-2 {
		t.Errorf("log = %+v", *l)
	}
	if !hasWarning(rep, "lost 2 events") {
		t.Errorf("no lost-events warning: %v", rep.Warnings)
	}
	for _, c := range rep.Changes {
		for _, w := range c.Writers {
			if w.Image == "" {
				t.Errorf("%s: writer %d without image", c.Key, w.PID)
			}
		}
	}
}

func hasWarning(rep report.Report, s string) bool {
	for _, w := range rep.Warnings {
		if strings.Contains(w, s) {
			return true
		}
	}
	return false
}

func TestRegistryLogOffOrUnavailable(t *testing.T) {
	started := false
	start := func() (RegistryLog, error) { started = true; return nil, errors.New("access denied") }
	if rep := runScenario(t, false, start); rep.RegistryLog != nil || started {
		t.Errorf("disabled: log %+v, started %v", rep.RegistryLog, started)
	}
	rep := runScenario(t, true, start)
	if rep.RegistryLog != nil || !hasWarning(rep, "could not start") || !hasWarning(rep, "access denied") {
		t.Errorf("failing start: log %+v, warnings %v", rep.RegistryLog, rep.Warnings)
	}
	rep = runScenario(t, true, nil)
	if rep.RegistryLog != nil || !hasWarning(rep, "not available on this platform") {
		t.Errorf("no platform support: warnings %v", rep.Warnings)
	}
	for _, c := range rep.Changes {
		if c.Writers != nil {
			t.Fatalf("writers without a log: %+v", c)
		}
	}
}

func withFolders(t *testing.T, r *Runner, sc folderstest.Scenario, limit time.Duration) {
	t.Helper()
	f, err := folders.NewFilter(folders.Defaults(), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	r.deps.FolderSetup = &folders.Setup{Config: folders.Config{Roots: []string{`C:\`}, Exclude: []string{`C:\Windows`}}, Filter: f, Limit: limit}
	r.deps.Folders = sc.Lister
}

func runInstall(t *testing.T, r *Runner) string {
	t.Helper()
	ctx := context.Background()
	r.ProcessStarted(ctx, detect.Process{PID: 100, PPID: 1, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`}, t0)
	r.ProcessStopped(100, t0.Add(30*time.Second))
	dir, err := r.Tick(ctx, t0.Add(time.Minute))
	if err != nil || dir == "" {
		t.Fatalf("no report: %v", err)
	}
	return dir
}

func readReport(t *testing.T, dir string) report.Report {
	t.Helper()
	var rep report.Report
	b, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestSessionFolders(t *testing.T) {
	fp := &fakeProc{}
	r, _, work := newRunner(t, fp, false)
	sc := folderstest.InstallScenario()
	sc.Before.OnList = func(string) {
		if fp.resumed != 0 {
			t.Error("the installer was resumed before the first folder listing finished")
		}
	}
	withFolders(t, r, sc, time.Minute)
	dir := runInstall(t, r)
	rep := readReport(t, dir)
	if rep.Folders == nil {
		t.Fatalf("no folders in the report; warnings %q", rep.Warnings)
	}
	if n := len(rep.CleanupFolders()); n != 7 || len(rep.Folders.Noise) != 3 {
		t.Errorf("cleanup %d, noise %d", n, len(rep.Folders.Noise))
	}
	ps, err := os.ReadFile(filepath.Join(dir, "cleanup.ps1"))
	if err != nil || !strings.Contains(string(ps), `C:\Program Files\Contoso\Widget`) {
		t.Errorf("cleanup.ps1: %v", err)
	}
	if es, _ := os.ReadDir(work); len(es) != 0 {
		t.Errorf("work dir not cleaned: %v", es)
	}
}

func TestSessionFolderLimit(t *testing.T) {
	r, _, _ := newRunner(t, &fakeProc{}, false)
	sc := folderstest.InstallScenario()
	sc.Before.OnList = func(string) { time.Sleep(20 * time.Millisecond) }
	withFolders(t, r, sc, 50*time.Millisecond)
	dir := runInstall(t, r)
	rep := readReport(t, dir)
	if rep.Folders != nil || len(rep.Changes) == 0 {
		t.Errorf("folders %v, registry changes %d", rep.Folders, len(rep.Changes))
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "longer than the limit (50ms), so folders are not tracked") {
		t.Errorf("warnings %q", rep.Warnings)
	}
	if _, err := os.Stat(filepath.Join(dir, "cleanup.ps1")); err == nil {
		t.Error("cleanup.ps1 written without a listing")
	}

	// the second listing hits the limit: partial result, said so
	r2, _, _ := newRunner(t, &fakeProc{}, false)
	sc2 := folderstest.InstallScenario()
	sc2.After.OnList = func(string) { time.Sleep(20 * time.Millisecond) }
	withFolders(t, r2, sc2, 50*time.Millisecond)
	rep2 := readReport(t, runInstall(t, r2))
	if rep2.Folders == nil || !rep2.Folders.Incomplete || !strings.Contains(strings.Join(rep2.Warnings, "\n"), "second folder listing took longer") {
		t.Errorf("incomplete second listing: %+v %q", rep2.Folders, rep2.Warnings)
	}
}

func TestSessionFoldersUnavailable(t *testing.T) {
	r, _, _ := newRunner(t, &fakeProc{}, false)
	withFolders(t, r, folderstest.InstallScenario(), time.Minute)
	r.deps.Folders = nil
	rep := readReport(t, runInstall(t, r))
	if rep.Folders != nil || !strings.Contains(strings.Join(rep.Warnings, "\n"), "folder listing is not available") {
		t.Errorf("folders %v warnings %q", rep.Folders, rep.Warnings)
	}
}

func TestOnBeginBeforeSuspendAndWarmFolders(t *testing.T) {
	fp := &fakeProc{}
	r, _, _ := newRunner(t, fp, false)
	if _, err := r.WarmFolders(context.Background()); !errors.Is(err, ErrNoWarmUp) || r.WarmUpEvery() != 0 {
		t.Errorf("warm-up without folder setup: %v, every %s", err, r.WarmUpEvery())
	}
	sc := folderstest.InstallScenario()
	withFolders(t, r, sc, time.Minute)
	r.deps.FolderSetup.WarmUp = time.Hour
	st, err := r.WarmFolders(context.Background())
	if err != nil || st.Dirs == 0 || r.WarmUpEvery() != time.Hour {
		t.Fatalf("warm-up: %+v %v", st, err)
	}
	begun := 0
	r.deps.OnBegin = func() {
		begun++
		if fp.suspended != 0 {
			t.Error("OnBegin called after the installer was suspended")
		}
	}
	runInstall(t, r)
	if begun != 1 {
		t.Errorf("OnBegin called %d times", begun)
	}
}

func creators(rep report.Report, path string) string {
	for _, list := range [][]report.FolderChange{rep.Folders.Changes, rep.Folders.Noise} {
		for _, c := range list {
			if strings.EqualFold(c.Path, path) {
				var out []string
				for _, w := range c.Creators {
					s := fmt.Sprintf("%d x%d", w.PID, w.Count)
					if w.Partial {
						s += " partial"
					}
					out = append(out, s)
				}
				return strings.Join(out, ",")
			}
		}
	}
	return "missing folder"
}

func TestFolderLogAttribution(t *testing.T) {
	src := filelogtest.Source{Events: filelogtest.InstallScenario(t0), Lost: 1}
	rep := runScenarioWith(t, func(r *Runner) {
		withFolders(t, r, folderstest.InstallScenario(), time.Minute)
		r.deps.FolderLog = true
		r.deps.StartFolderLog = func() (FolderLog, error) { return filelog.Start(src.New(), time.Second) }
	})
	if rep.Folders == nil || rep.Folders.Log == nil {
		t.Fatalf("no folder log; warnings %q", rep.Warnings)
	}
	for path, want := range map[string]string{
		`C:\Program Files\Contoso\Widget`:                                        "912 x1",
		`C:\ProgramData\Package Cache`:                                           "4120 x1",
		`C:\Users\ops\AppData\Local\Contoso\Widget`:                              "4188 x1",
		`C:\Users\ops\AppData\Roaming\Contoso`:                                   "4120 x1 partial",
		`C:\Config.Msi`:                                                          "912 x1",
		`C:\ProgramData\Microsoft\Windows\WER\ReportArchive`:                     "", // outside the session
		`C:\Users\ops\AppData\Local\Temp\{8B2F7C11-3E5D-4A90-B6C2-7D1E9F0A4C55}`: "4120 x1",
	} {
		if got := creators(rep, path); got != want {
			t.Errorf("%s: creators %q, want %q", path, got, want)
		}
	}
	l := rep.Folders.Log
	if l.Watched != 18 || l.Attributed != 7 || l.Inside != 9 || len(l.Unmatched) != 2 || l.EventsLost != 1 {
		t.Errorf("log = %+v", l)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "folder event log lost 1 events") {
		t.Errorf("warnings %q", rep.Warnings)
	}
}

func TestFolderLogOffOrUnavailable(t *testing.T) {
	// Without the folder listing the log does not start.
	started := false
	rep := runScenarioWith(t, func(r *Runner) {
		r.deps.FolderLog = true
		r.deps.StartFolderLog = func() (FolderLog, error) { started = true; return nil, errors.New("unused") }
	})
	if started || rep.Folders != nil {
		t.Errorf("folder log started without the listing: %v", rep.Folders)
	}
	for _, c := range []struct {
		start func() (FolderLog, error)
		warn  string
	}{
		{nil, "folder event log is not available"},
		{func() (FolderLog, error) { return nil, errors.New("access denied") }, "could not start, no folder creators listed: access denied"},
	} {
		rep := runScenarioWith(t, func(r *Runner) {
			withFolders(t, r, folderstest.InstallScenario(), time.Minute)
			r.deps.FolderLog, r.deps.StartFolderLog = true, c.start
		})
		if rep.Folders == nil || rep.Folders.Log != nil || !strings.Contains(strings.Join(rep.Warnings, "\n"), c.warn) {
			t.Errorf("folders %+v, warnings %q", rep.Folders, rep.Warnings)
		}
	}
}
