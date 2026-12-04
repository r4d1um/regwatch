// SPDX-License-Identifier: MIT

package watch

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/folders/folderstest"
	"github.com/r4d1um/regwatch/internal/reglog"
	"github.com/r4d1um/regwatch/internal/reglog/reglogtest"
	"github.com/r4d1um/regwatch/internal/report"
	"github.com/r4d1um/regwatch/internal/reports"
	"github.com/r4d1um/regwatch/internal/session"
	"github.com/r4d1um/regwatch/internal/settings"
	"github.com/r4d1um/regwatch/internal/watch/watchtest"
)

var t0 = time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)

type env struct {
	t       *testing.T
	clock   *watchtest.Clock
	store   *settings.Store
	stats   *Stats
	events  chan etw.Event
	srcDone chan error
	reports string
	work    string
	cancel  context.CancelFunc
	result  chan error
}

func start(t *testing.T, once bool, tweak func(*Options)) *env {
	t.Helper()
	e := &env{t: t, clock: watchtest.NewClock(t0), store: settings.NewMemory(settings.Defaults()), stats: &Stats{},
		events: make(chan etw.Event, 16), srcDone: make(chan error, 1), reports: t.TempDir(), work: t.TempDir(),
		result: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	o := Options{Deps: watchtest.Deps(e.reports, e.work, t.Logf), Store: e.store, Once: once, Stats: e.stats,
		Now: e.clock.Now, TickEvery: 2 * time.Millisecond}
	if tweak != nil {
		tweak(&o)
	}
	go func() {
		// The fake source ends when the context does, like the ETW consumer.
		<-ctx.Done()
		e.srcDone <- nil
	}()
	go func() { e.result <- Run(ctx, e.events, e.srcDone, o) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-e.result:
		case <-time.After(5 * time.Second):
			t.Error("loop did not stop")
		}
	})
	return e
}

func (e *env) waitFor(what string, cond func(Status) bool) Status {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := e.stats.Get(); cond(s) {
			return s
		}
		time.Sleep(time.Millisecond)
	}
	e.t.Fatalf("timed out waiting for %s; status %+v", what, e.stats.Get())
	return Status{}
}

func (e *env) install(at time.Time, pid uint32) {
	e.events <- watchtest.Start(at, pid, 1, watchtest.Setup, `"`+watchtest.Setup+`"`)
	e.waitFor("session", func(s Status) bool { return s.ActiveSession != "" })
	e.events <- watchtest.Stop(at.Add(30*time.Second), pid)
}

func readReport(t *testing.T, dir string) report.Report {
	t.Helper()
	list, _, err := reports.List(dir)
	if err != nil || len(list) != 1 {
		t.Fatalf("reports %v, %v", list, err)
	}
	f, err := os.Open(filepath.Join(dir, list[0].ID, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var r report.Report
	if err := json.NewDecoder(f).Decode(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOnceWritesReport(t *testing.T) {
	e := start(t, true, nil)
	e.install(t0, 4120)
	e.waitFor("exit event", func(s Status) bool { return s.Events == 2 })
	e.clock.Set(t0.Add(30*time.Second + 16*time.Second)) // exit + default grace 15 s
	select {
	case err := <-e.result:
		if err != nil {
			t.Fatal(err)
		}
		e.result <- nil // for the cleanup
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not end after the first report")
	}
	s := e.stats.Get()
	if s.Reports != 1 || s.Sessions != 1 || s.ProcessStarts != 1 || s.ActiveSession != "" || s.Errors != 0 {
		t.Errorf("status %+v", s)
	}
	r := readReport(t, e.reports)
	if r.Session.Rule != "setup-exe" || r.Summary.KeysAdded == 0 {
		t.Errorf("report %+v", r.Session)
	}
	if left, _ := os.ReadDir(e.work); len(left) != 0 {
		t.Errorf("snapshots kept although keep_hives is off: %v", left)
	}
}

func TestSettingsWaitForTheSessionToEnd(t *testing.T) {
	e := start(t, false, nil)
	e.waitFor("first apply", func(s Status) bool { return s.SettingsApplied == 1 })
	e.install(t0, 4120)

	s, rev := e.store.Get()
	s.Grace = settings.Duration(time.Minute)
	s.KeepHives = true
	if _, err := e.store.Put(s, rev); err != nil {
		t.Fatal(err)
	}
	e.waitFor("pending settings", func(s Status) bool { return s.SettingsPending })
	if st := e.stats.Get(); st.SettingsApplied != 1 {
		t.Fatalf("settings applied during a session: %+v", st)
	}

	// The running session still uses the old 15 s grace period.
	e.clock.Set(t0.Add(46 * time.Second))
	st := e.waitFor("report + apply", func(s Status) bool { return s.Reports == 1 && s.SettingsApplied == 2 })
	if st.SettingsPending {
		t.Error("still pending after the session ended")
	}

	// The next session uses the new settings: 60 s grace, snapshots kept.
	t1 := t0.Add(10 * time.Minute)
	e.clock.Set(t1)
	e.install(t1, 5000)
	e.waitFor("exit event", func(s Status) bool { return s.Events == 4 })
	e.clock.Set(t1.Add(30*time.Second + 20*time.Second))
	time.Sleep(20 * time.Millisecond)
	if st := e.stats.Get(); st.Reports != 1 {
		t.Fatalf("session ended before the new 60 s grace period: %+v", st)
	}
	e.clock.Set(t1.Add(30*time.Second + 61*time.Second))
	e.waitFor("second report", func(s Status) bool { return s.Reports == 2 })
	if left, _ := os.ReadDir(e.work); len(left) != 1 {
		t.Errorf("keep_hives: work dir has %d entries, want the second session's snapshots", len(left))
	}
}

func TestStopFinishesRunningSession(t *testing.T) {
	e := start(t, false, nil)
	e.events <- watchtest.Start(t0, 4120, 1, watchtest.Setup, "")
	e.waitFor("session", func(s Status) bool { return s.ActiveSession != "" })
	e.cancel()
	select {
	case err := <-e.result:
		if err != nil {
			t.Fatal(err)
		}
		e.result <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("no stop")
	}
	r := readReport(t, e.reports)
	if !strings.Contains(strings.Join(r.Warnings, "|"), "session ended: stopped") {
		t.Errorf("warnings %q", r.Warnings)
	}
	if e.stats.Get().SourceRunning {
		t.Error("source still marked running")
	}
}

func TestSourceFailureEndsLoop(t *testing.T) {
	e := start(t, false, nil)
	e.waitFor("start", func(s Status) bool { return s.SourceRunning })
	e.srcDone <- errors.New("etw: session lost")
	select {
	case err := <-e.result:
		if err == nil || !strings.Contains(err.Error(), "session lost") {
			t.Fatalf("err = %v", err)
		}
		e.result <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("loop kept running")
	}
	if e.stats.Get().SourceRunning {
		t.Error("source still marked running")
	}
}

func TestPrunesOldReportsAtStart(t *testing.T) {
	old := t.TempDir()
	r := report.New("test", report.Session{ID: "20250101-090000-1", Started: t0.AddDate(-1, 0, 0), Ended: t0.AddDate(-1, 0, 0)}, nil, nil, nil)
	if err := session.WriteReport(r, filepath.Join(old, r.Session.ID)); err != nil {
		t.Fatal(err)
	}
	e := start(t, false, func(o *Options) { o.Deps.ReportDir = old })
	e.waitFor("prune", func(s Status) bool { return s.Pruned == 1 })
	if _, err := os.Stat(filepath.Join(old, r.Session.ID)); !os.IsNotExist(err) {
		t.Errorf("old report still there: %v", err)
	}
}

func TestOverrideApplies(t *testing.T) {
	e := start(t, true, func(o *Options) {
		o.Override = func(s *settings.Settings) { s.Grace = settings.Duration(2 * time.Second) }
	})
	e.install(t0, 4120)
	e.waitFor("exit event", func(s Status) bool { return s.Events == 2 })
	e.clock.Set(t0.Add(33 * time.Second))
	e.waitFor("report with the 2 s grace override", func(s Status) bool { return s.Reports == 1 })
}

func TestInvalidOverrideFailsStart(t *testing.T) {
	err := Run(context.Background(), nil, nil, Options{Store: settings.NewMemory(settings.Defaults()),
		Override: func(s *settings.Settings) { s.MaxDuration = 0 }})
	if err == nil || !strings.Contains(err.Error(), "max_duration") {
		t.Errorf("err = %v", err)
	}
}

func TestRegistryLogFollowsSettings(t *testing.T) {
	starts := 0
	e := start(t, true, func(o *Options) {
		s := settings.Defaults()
		s.RegistryLog = true
		o.Store = settings.NewMemory(s)
		o.Deps.StartRegistryLog = func() (session.RegistryLog, error) {
			starts++
			return reglog.Start(reglogtest.Source{Events: reglogtest.InstallScenario(t0)}.New(), time.Second)
		}
	})
	e.install(t0, reglogtest.PIDSetup)
	e.waitFor("exit event", func(s Status) bool { return s.Events == 2 })
	e.clock.Set(t0.Add(46 * time.Second))
	select {
	case <-e.result:
		e.result <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("no report")
	}
	r := readReport(t, e.reports)
	if starts != 1 || r.RegistryLog == nil || r.RegistryLog.Attributed == 0 {
		t.Fatalf("starts %d, log %+v", starts, r.RegistryLog)
	}
	for _, c := range r.Changes {
		if c.Value != nil && *c.Value == "InstallDir" {
			if len(c.Writers) != 1 || c.Writers[0].PID != reglogtest.PIDSetup || c.Writers[0].Image != watchtest.Setup {
				t.Errorf("InstallDir writers %+v", c.Writers)
			}
		}
	}
}

// warmEnv runs the loop with the folder listing on C:\ of the sample
// scenario and a 10-minute warm-up interval. first, when set, is called
// before the very first folder read (to hold the warm-up).
func warmEnv(t *testing.T, first func()) (*env, *folderstest.Mem) {
	sc := folderstest.InstallScenario()
	var done atomic.Bool // not sync.Once: other reads must not wait for first
	if first != nil {
		sc.Before.OnList = func(string) {
			if done.CompareAndSwap(false, true) {
				first()
			}
		}
	}
	e := start(t, false, func(o *Options) {
		s := settings.Defaults()
		s.Folders.Roots, s.Folders.WarmUp = []string{`C:\`}, settings.Duration(10*time.Minute)
		o.Store = settings.NewMemory(s)
		o.Deps.Folders = sc.Lister
	})
	return e, sc.Before
}

func TestFolderWarmUpRuns(t *testing.T) {
	e, mem := warmEnv(t, nil)
	st := e.waitFor("warm-up at start", func(s Status) bool { return s.WarmUps == 1 })
	if st.WarmUpRunning || st.LastWarmUpDirs == 0 || st.LastWarmUpDirs != mem.Calls() || !st.LastWarmUpAt.Equal(t0) {
		t.Errorf("status after the warm-up %+v (%d folders read)", st, mem.Calls())
	}
	e.clock.Set(t0.Add(9 * time.Minute))
	time.Sleep(20 * time.Millisecond)
	if n := e.stats.Get().WarmUps; n != 1 {
		t.Fatalf("warmed up again after 9 minutes (%d)", n)
	}
	e.clock.Set(t0.Add(10 * time.Minute))
	e.waitFor("second warm-up", func(s Status) bool { return s.WarmUps == 2 })
}

func TestSessionStopsFolderWarmUp(t *testing.T) {
	held, release := make(chan struct{}), make(chan struct{})
	e, _ := warmEnv(t, func() { close(held); <-release })
	<-held // the warm-up is inside its first folder read
	if !e.stats.Get().WarmUpRunning {
		t.Error("warm-up not marked running")
	}
	e.install(t0, 4120) // the session's own listing goes on meanwhile
	close(release)
	st := e.waitFor("warm-up stopped", func(s Status) bool { return !s.WarmUpRunning })
	if st.WarmUps != 0 {
		t.Errorf("a cancelled warm-up counted as done: %+v", st)
	}
	// While the session runs and right after it, no new warm-up: the
	// session's second listing has just read the folders.
	e.clock.Set(t0.Add(46 * time.Second))
	e.waitFor("report", func(s Status) bool { return s.Reports == 1 })
	time.Sleep(20 * time.Millisecond)
	if st := e.stats.Get(); st.WarmUps != 0 || st.WarmUpRunning {
		t.Fatalf("warm-up right after the session: %+v", st)
	}
	e.clock.Set(t0.Add(46*time.Second + 10*time.Minute))
	e.waitFor("warm-up 10 minutes after the session", func(s Status) bool { return s.WarmUps == 1 })
}

func TestFolderWarmUpOff(t *testing.T) {
	e := start(t, false, func(o *Options) {
		s := settings.Defaults()
		s.Folders.Roots, s.Folders.WarmUp = []string{`C:\`}, 0
		o.Store = settings.NewMemory(s)
	})
	e.waitFor("first apply", func(s Status) bool { return s.SettingsApplied == 1 })
	time.Sleep(20 * time.Millisecond)
	if st := e.stats.Get(); st.WarmUps != 0 || st.WarmUpRunning {
		t.Errorf("warm-up ran although it is off: %+v", st)
	}
}
