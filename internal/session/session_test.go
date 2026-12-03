// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
	"github.com/r4d1um/regwatch/internal/hive/hivetest"
	"github.com/r4d1um/regwatch/internal/noise"
	"github.com/r4d1um/regwatch/internal/proc"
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
