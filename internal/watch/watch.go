// SPDX-License-Identifier: MIT

// Package watch is the main loop of "regwatch run" and "regwatch service":
// it feeds process events into the session runner, ends finished sessions,
// applies changed settings between sessions and deletes old reports. The
// event source is passed in, so the loop is tested on Linux.
package watch

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/folders"
	"github.com/r4d1um/regwatch/internal/reports"
	"github.com/r4d1um/regwatch/internal/session"
	"github.com/r4d1um/regwatch/internal/settings"
)

// Options configure the loop.
type Options struct {
	// Deps for the session runner; KeepHives and RegistryLog are taken from
	// the settings.
	Deps  session.Deps
	Store *settings.Store
	// Override changes the settings for this process only (flags of
	// "regwatch run"); it is applied after every reload and never saved.
	Override func(*settings.Settings)
	// Once ends the loop after the first report.
	Once  bool
	Stats *Stats
	Now   func() time.Time
	// TickEvery is how often finished sessions are checked (default 1 s);
	// PruneEvery how often old reports are deleted (default 1 h).
	TickEvery, PruneEvery time.Duration
	// StopTimeout is how long to wait for the event source after ctx ends.
	StopTimeout time.Duration
}

// Status is what /healthz, /metrics and the UI show.
type Status struct {
	Started         time.Time `json:"started"`
	LastTick        time.Time `json:"last_tick"`
	SourceRunning   bool      `json:"source_running"`
	Events          int64     `json:"events"`
	ProcessStarts   int64     `json:"process_starts"`
	Sessions        int64     `json:"sessions"`
	Reports         int64     `json:"reports"`
	Errors          int64     `json:"errors"`
	SettingsApplied int64     `json:"settings_applied"`
	SettingsPending bool      `json:"settings_pending"`
	Pruned          int64     `json:"pruned"`
	ActiveSession   string    `json:"active_session,omitempty"`
	ActiveRule      string    `json:"active_rule,omitempty"`
	ActiveSince     time.Time `json:"active_since,omitempty"`
	ActiveProcesses int       `json:"active_processes,omitempty"`
	LastReport      string    `json:"last_report,omitempty"`
	LastReportAt    time.Time `json:"last_report_at,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
	LastErrorAt     time.Time `json:"last_error_at,omitempty"`
	// Folder warm-up: a background listing between sessions that keeps
	// the folders in the file system cache for the next first listing.
	WarmUpRunning     bool      `json:"folder_warm_up_running"`
	WarmUps           int64     `json:"folder_warm_ups"`
	LastWarmUpAt      time.Time `json:"last_folder_warm_up_at,omitempty"`
	LastWarmUpSeconds float64   `json:"last_folder_warm_up_seconds,omitempty"`
	LastWarmUpDirs    int       `json:"last_folder_warm_up_folders,omitempty"`
}

// Stats is the shared, concurrency-safe Status.
type Stats struct {
	mu sync.Mutex
	st Status
}

// Get returns a copy of the status.
func (s *Stats) Get() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st
}

// Set replaces the status (tests and the demo tool).
func (s *Stats) Set(st Status) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st = st
}

func (s *Stats) update(f func(*Status)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.st)
}

type loop struct {
	o       Options
	runner  *session.Runner
	cur     settings.Settings
	pending bool
	images  map[uint32]string

	// folder warm-up; only the loop goroutine touches these
	warmRunning bool
	warmCancel  context.CancelFunc
	warmDone    chan warmResult
	lastWarm    time.Time // last finished warm-up or session (zero: run soon)
}

type warmResult struct {
	st  folders.Stats
	err error
}

// Run processes events until ctx ends, the source stops (srcDone) or, with
// Once, the first report is written. When ctx ends a running session is
// finished and its report written.
func Run(ctx context.Context, events <-chan etw.Event, srcDone <-chan error, o Options) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Stats == nil {
		o.Stats = &Stats{}
	}
	if o.TickEvery <= 0 {
		o.TickEvery = time.Second
	}
	if o.PruneEvery <= 0 {
		o.PruneEvery = time.Hour
	}
	if o.StopTimeout <= 0 {
		o.StopTimeout = 10 * time.Second
	}
	if o.Deps.Log == nil {
		o.Deps.Log = func(string, ...any) {}
	}
	l := &loop{o: o, images: map[uint32]string{}, warmDone: make(chan warmResult, 1)}
	now := o.Now()
	o.Stats.update(func(s *Status) { s.Started, s.LastTick, s.SourceRunning = now, now, true })
	if err := l.apply(); err != nil {
		return err
	}
	l.prune(now)

	tick := time.NewTicker(o.TickEvery)
	defer tick.Stop()
	lastPrune := now
	for {
		select {
		case e := <-events:
			l.event(ctx, e)
		case <-tick.C:
			now := o.Now()
			dir := l.tick(ctx, now)
			if dir != "" && o.Once {
				return nil
			}
			if now.Sub(lastPrune) >= o.PruneEvery {
				lastPrune = now
				l.prune(now)
			}
			l.maybeWarm(ctx, now)
		case w := <-l.warmDone:
			l.warmed(w)
		case <-o.Store.Changed():
			l.pending = true
			o.Stats.update(func(s *Status) { s.SettingsPending = true })
			l.applyIfIdle()
		case err := <-srcDone:
			o.Stats.update(func(s *Status) { s.SourceRunning = false })
			if ctx.Err() != nil {
				l.stop("stopped")
				return nil
			}
			if err == nil {
				err = fmt.Errorf("event source stopped")
			}
			l.stop("event source failed")
			return err
		case <-ctx.Done():
			l.cancelWarm()
			l.stop("stopped")
			select {
			case err := <-srcDone:
				o.Stats.update(func(s *Status) { s.SourceRunning = false })
				return err
			case <-time.After(o.StopTimeout):
				return fmt.Errorf("event source did not stop within %s", o.StopTimeout)
			}
		}
	}
}

// apply builds a new runner from the current settings. It is only called
// when no session runs, because the tracker holds the session.
func (l *loop) apply() error {
	s, _ := l.o.Store.Get()
	if l.o.Override != nil {
		l.o.Override(&s)
	}
	c, err := s.Compile()
	if err != nil {
		if l.runner == nil {
			return fmt.Errorf("settings: %w", err)
		}
		l.o.Deps.Log("settings not applied: %v", err)
		l.fail(err)
		l.pending = false
		l.o.Stats.update(func(st *Status) { st.SettingsPending = false })
		return nil
	}
	d := l.o.Deps
	d.KeepHives, d.RegistryLog, d.FolderSetup = s.KeepHives, s.RegistryLog, c.Folders
	d.FolderLog = c.Folders != nil && s.Folders.Log
	d.OnBegin = l.cancelWarm
	// new roots or limits: stop a running warm-up and warm up again soon
	l.cancelWarm()
	l.lastWarm = time.Time{}
	l.runner = session.New(d, detect.NewTracker(c.Matcher, c.Config), c.Filter)
	l.cur, l.pending = s, false
	l.o.Stats.update(func(st *Status) { st.SettingsApplied++; st.SettingsPending = false })
	l.o.Deps.Log("settings applied: %d detection rules, %d noise rules, grace %s, end when %s, max %s, keep reports %s, registry log %s, folders %s",
		len(s.Detection), len(s.Noise), c.Config.Grace, c.Config.EndWhen, c.Config.MaxDuration, retention(s), onOff(s.RegistryLog), folderInfo(c, s.Folders.Log))
	return nil
}

func retention(s settings.Settings) string {
	if s.RetentionDays == 0 {
		return "forever"
	}
	return fmt.Sprintf("%d days", s.RetentionDays)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func (l *loop) applyIfIdle() {
	if l.pending && l.runner.Active() == nil {
		_ = l.apply()
	}
}

func (l *loop) event(ctx context.Context, e etw.Event) {
	l.o.Stats.update(func(s *Status) { s.Events++ })
	switch e.Kind {
	case etw.ProcessStart:
		l.images[e.PID] = e.Image
		wasActive := l.runner.Active() != nil
		l.runner.ProcessStarted(ctx, detect.Process{PID: e.PID, PPID: e.PPID, Image: e.Image,
			CommandLine: e.CommandLine, ParentImage: l.images[e.PPID]}, e.Time)
		l.o.Stats.update(func(s *Status) {
			s.ProcessStarts++
			if !wasActive && l.runner.Active() != nil {
				s.Sessions++
			}
		})
	case etw.ProcessStop:
		l.runner.ProcessStopped(e.PID, e.Time)
		delete(l.images, e.PID)
	}
	l.syncActive()
}

func (l *loop) tick(ctx context.Context, now time.Time) string {
	dir, err := l.runner.Tick(ctx, now)
	l.done(dir, err, now)
	l.o.Stats.update(func(s *Status) { s.LastTick = now })
	l.applyIfIdle()
	return dir
}

func (l *loop) stop(note string) {
	now := l.o.Now()
	dir, err := l.runner.Stop(context.Background(), now, note)
	l.done(dir, err, now)
}

func (l *loop) done(dir string, err error, now time.Time) {
	if err != nil {
		l.o.Deps.Log("error: %v", err)
		l.fail(err)
	}
	if dir != "" {
		l.o.Stats.update(func(s *Status) { s.Reports++; s.LastReport, s.LastReportAt = dir, now })
		l.lastWarm = now // the session's second listing just read the folders
	}
	l.syncActive()
}

func (l *loop) fail(err error) {
	now := l.o.Now()
	l.o.Stats.update(func(s *Status) { s.Errors++; s.LastError, s.LastErrorAt = err.Error(), now })
}

func (l *loop) syncActive() {
	a := l.runner.Active()
	l.o.Stats.update(func(s *Status) {
		if a == nil {
			s.ActiveSession, s.ActiveRule, s.ActiveSince, s.ActiveProcesses = "", "", time.Time{}, 0
			return
		}
		s.ActiveSession, s.ActiveRule, s.ActiveSince, s.ActiveProcesses = a.ID, a.Rule, a.Started, len(a.Members)
	})
}

func (l *loop) prune(now time.Time) {
	gone, err := reports.Prune(l.o.Deps.ReportDir, l.cur.Retention(), now)
	if err != nil {
		l.o.Deps.Log("deleting old reports: %v", err)
		l.fail(err)
	}
	if len(gone) > 0 {
		l.o.Deps.Log("deleted %d reports older than %s", len(gone), retention(l.cur))
		l.o.Stats.update(func(s *Status) { s.Pruned += int64(len(gone)) })
	}
}

func folderInfo(c *settings.Compiled, log bool) string {
	if c.Folders == nil {
		return "off"
	}
	warm := "off"
	if c.Folders.WarmUp > 0 {
		warm = "every " + settings.Duration(c.Folders.WarmUp).String()
	}
	return fmt.Sprintf("%s (limit %s, warm-up %s, folder log %s)", strings.Join(c.Folders.Config.Roots, "; "), c.Folders.Limit, warm, onOff(log))
}

// maybeWarm starts the background folder listing when no session runs and
// the last one (or the last session) is older than the warm-up interval.
func (l *loop) maybeWarm(ctx context.Context, now time.Time) {
	every := l.runner.WarmUpEvery()
	if every == 0 || l.warmRunning || l.runner.Active() != nil || ctx.Err() != nil {
		return
	}
	if !l.lastWarm.IsZero() && now.Sub(l.lastWarm) < every {
		return
	}
	wctx, cancel := context.WithCancel(ctx)
	l.warmRunning, l.warmCancel = true, cancel
	l.o.Stats.update(func(s *Status) { s.WarmUpRunning = true })
	r, done := l.runner, l.warmDone
	go func() {
		st, err := r.WarmFolders(wctx)
		done <- warmResult{st, err}
	}()
}

// cancelWarm stops a running warm-up; its result still arrives on warmDone.
func (l *loop) cancelWarm() {
	if l.warmCancel != nil {
		l.warmCancel()
		l.warmCancel = nil
	}
}

func (l *loop) warmed(w warmResult) {
	l.cancelWarm()
	l.warmRunning = false
	now := l.o.Now()
	switch {
	case w.err == nil:
		l.lastWarm = now
		l.o.Deps.Log("folders warmed up: %d folders in %s", w.st.Dirs, w.st.Took.Round(time.Millisecond))
		l.o.Stats.update(func(s *Status) {
			s.WarmUpRunning = false
			s.WarmUps++
			s.LastWarmUpAt, s.LastWarmUpSeconds, s.LastWarmUpDirs = now, w.st.Took.Seconds(), w.st.Dirs
		})
		return
	case errors.Is(w.err, context.Canceled):
		l.o.Deps.Log("folder warm-up stopped after %d folders (session began, settings changed or shutting down)", w.st.Dirs)
	default:
		l.o.Deps.Log("folder warm-up failed: %v", w.err)
		l.lastWarm = now // do not retry every second
	}
	l.o.Stats.update(func(s *Status) { s.WarmUpRunning = false })
}
