// SPDX-License-Identifier: MIT

// Package session wires the parts together: process events go to the
// tracker; when a session begins the installer is suspended, the first
// snapshot is taken and the installer resumed; when it ends the second
// snapshot is taken, diffed against the first and written as a report.
// All side effects come in through Deps, so the flow is tested on Linux.
package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
	"github.com/r4d1um/regwatch/internal/filelog"
	"github.com/r4d1um/regwatch/internal/folders"
	"github.com/r4d1um/regwatch/internal/hive"
	"github.com/r4d1um/regwatch/internal/hivediff"
	"github.com/r4d1um/regwatch/internal/noise"
	"github.com/r4d1um/regwatch/internal/proc"
	"github.com/r4d1um/regwatch/internal/reglog"
	"github.com/r4d1um/regwatch/internal/report"
	"github.com/r4d1um/regwatch/internal/snapshot"
)

// Deps are the side effects the runner needs.
type Deps struct {
	Suspend   func(pid uint32) (proc.ResumeFunc, error)
	Saver     snapshot.Saver
	Users     func() ([]string, error)
	Log       func(format string, args ...any)
	Version   string
	ReportDir string // reports go to ReportDir/<session id>/
	WorkDir   string // raw hive snapshots
	KeepHives bool   // keep the snapshot files after the report is written
	// RegistryLog turns on the optional registry event log, which says
	// which process wrote each change. StartRegistryLog starts one for a
	// session; nil means the platform has none.
	RegistryLog      bool
	StartRegistryLog func() (RegistryLog, error)
	// FolderSetup turns on the folder listing (nil: off). Folders returns
	// the lister for the first (after=false) and second listing; nil means
	// the platform has none.
	FolderSetup *folders.Setup
	Folders     func(after bool) folders.Lister
	// FolderLog turns on the optional folder event log (only with the
	// folder listing), which says which process created each new folder.
	// StartFolderLog starts one for a session; nil means the platform has
	// none.
	FolderLog      bool
	StartFolderLog func() (FolderLog, error)
	// CanonPath turns a path into the form both the listing and the folder
	// log compare in (Windows: long names instead of 8.3); nil: as is.
	CanonPath func(string) string
	// OnBegin is called when a session begins, before the installer is
	// suspended (the watch loop stops its background folder warm-up there).
	OnBegin func()
}

// FolderLog is a running folder event log (*filelog.Log on Windows).
type FolderLog interface {
	Watch(pid uint32, from time.Time)
	Unwatch(pid uint32, to time.Time)
	Finish() (filelog.Result, error)
}

// RegistryLog is a running registry event log (*reglog.Log on Windows).
type RegistryLog interface {
	Watch(pid uint32, from time.Time)
	Unwatch(pid uint32, to time.Time)
	Finish() (reglog.Result, error)
}

// Runner reacts to process events.
type Runner struct {
	deps    Deps
	tracker *detect.Tracker
	filter  *noise.Filter
	before  *snapshot.Snapshot
	targets []snapshot.Target
	beginOK bool
	notes   []string
	rl      RegistryLog
	flog    FolderLog
	fl      *folders.Listing
}

// New creates a runner.
func New(d Deps, t *detect.Tracker, f *noise.Filter) *Runner {
	if d.Log == nil {
		d.Log = func(string, ...any) {}
	}
	return &Runner{deps: d, tracker: t, filter: f}
}

// ProcessStarted handles a start event.
func (r *Runner) ProcessStarted(ctx context.Context, p detect.Process, at time.Time) {
	d := r.tracker.Start(p, at)
	if !d.Begin {
		if d.Joined {
			r.deps.Log("session %s: pid %d (%s) joined: %s", r.tracker.Active().ID, p.PID, p.Image, d.Reason)
			if r.rl != nil {
				r.rl.Watch(p.PID, at)
			}
			if r.flog != nil {
				r.flog.Watch(p.PID, at)
			}
		}
		return
	}
	s := r.tracker.Active()
	if r.deps.OnBegin != nil {
		r.deps.OnBegin()
	}
	r.deps.Log("session %s: begins with pid %d (%s), %s", s.ID, p.PID, p.Image, d.Reason)
	r.notes, r.beginOK = nil, false

	resume, err := r.deps.Suspend(p.PID)
	if err != nil {
		// Still useful: changes the installer made in the few milliseconds
		// before the snapshot will be missing; the report says so.
		r.notes = append(r.notes, "could not suspend the installer; changes made before the first snapshot may be missing: "+err.Error())
	}
	// The log starts while the installer is suspended, so it sees the
	// installer's first key handles; earlier events of the installer are
	// replayed from the log's ring.
	r.startLog(s.ID, p.PID, at)
	r.startFolderLog(s.ID, p.PID, at)
	users, err := r.deps.Users()
	if err != nil {
		r.notes = append(r.notes, "could not list user hives: "+err.Error())
	}
	r.targets = snapshot.Targets(users)
	// The folder listing runs next to the hive saves; the installer stays
	// paused until both are done.
	r.fl = nil
	listed := r.listFolders(ctx, s.ID)
	r.before, err = snapshot.Take(ctx, r.deps.Saver, filepath.Join(r.deps.WorkDir, s.ID, "before"), r.targets)
	r.fl = listed()
	if resume != nil {
		if rerr := resume(); rerr != nil {
			r.deps.Log("session %s: RESUME FAILED: %v", s.ID, rerr)
		}
	}
	if err != nil {
		r.deps.Log("session %s: first snapshot failed: %v", s.ID, err)
		r.tracker.Abort(at, "first snapshot failed")
		_, _ = r.stopLog()
		_, _ = r.stopFolderLog()
		return
	}
	r.notes = append(r.notes, r.before.Warnings...)
	r.beginOK = true
}

func (r *Runner) folderConfig() folders.Config {
	cfg := r.deps.FolderSetup.Config
	// never list RegWatch's own snapshots and reports
	cfg.Exclude = append(append([]string(nil), cfg.Exclude...),
		folders.FromNative(r.deps.WorkDir), folders.FromNative(r.deps.ReportDir))
	return cfg
}

// ErrNoWarmUp is returned by WarmFolders when the folder listing or its
// warm-up is off, or the platform has no lister.
var ErrNoWarmUp = errors.New("folder warm-up is off")

// WarmUpEvery is how often WarmFolders should run between sessions (0: never).
func (r *Runner) WarmUpEvery() time.Duration {
	if r.deps.FolderSetup == nil || r.deps.Folders == nil {
		return 0
	}
	return r.deps.FolderSetup.WarmUp
}

// WarmFolders lists the session's folders without keeping anything, so
// the next first listing finds them in the file system cache. It only
// reads the runner's fixed dependencies, so it may run in another
// goroutine while the runner handles events.
func (r *Runner) WarmFolders(ctx context.Context) (folders.Stats, error) {
	if r.WarmUpEvery() == 0 {
		return folders.Stats{}, ErrNoWarmUp
	}
	return folders.Warm(ctx, r.deps.Folders(false), r.folderConfig())
}

// listFolders starts the first folder listing; the returned function waits
// for it and gives nil when it is off or failed (with a note saying why).
func (r *Runner) listFolders(ctx context.Context, id string) func() *folders.Listing {
	fs := r.deps.FolderSetup
	if fs == nil {
		return func() *folders.Listing { return nil }
	}
	if r.deps.Folders == nil {
		r.notes = append(r.notes, "the folder listing is not available on this platform; folders not tracked")
		return func() *folders.Listing { return nil }
	}
	done := make(chan struct{})
	var fl *folders.Listing
	var err error
	go func() {
		defer close(done)
		lctx, cancel := context.WithTimeout(ctx, fs.Limit)
		defer cancel()
		fl, err = folders.Before(lctx, r.deps.Folders(false), r.folderConfig(), filepath.Join(r.deps.WorkDir, id, "folders-before.txt.gz"))
	}()
	return func() *folders.Listing {
		<-done
		switch {
		case errors.Is(err, folders.ErrLimit):
			r.deps.Log("session %s: folder listing took longer than %s, folders not tracked", id, fs.Limit)
			r.notes = append(r.notes, fmt.Sprintf("listing the folders took longer than the limit (%s), so folders are not tracked in this session; raise the limit or list fewer folders in the settings", fs.Limit))
			return nil
		case err != nil:
			r.deps.Log("session %s: folder listing failed: %v", id, err)
			r.notes = append(r.notes, "the folder listing failed, folders are not tracked: "+err.Error())
			return nil
		}
		r.deps.Log("session %s: listed %d folders in %s", id, fl.Stats.Dirs, fl.Stats.Took.Round(time.Millisecond))
		if fl.Stats.Took > 5*time.Second {
			r.notes = append(r.notes, fmt.Sprintf("the installer was paused for %s while %d folders were listed",
				fl.Stats.Took.Round(time.Second), fl.Stats.Dirs))
		}
		return fl
	}
}

// Active returns the running session or nil.
func (r *Runner) Active() *detect.Session { return r.tracker.Active() }

// ProcessStopped handles an exit event.
func (r *Runner) ProcessStopped(pid uint32, at time.Time) {
	r.tracker.Stop(pid, at)
	if r.rl != nil {
		r.rl.Unwatch(pid, at)
	}
	if r.flog != nil {
		r.flog.Unwatch(pid, at)
	}
}

func (r *Runner) startLog(id string, pid uint32, at time.Time) {
	r.rl = nil
	if !r.deps.RegistryLog {
		return
	}
	if r.deps.StartRegistryLog == nil {
		r.notes = append(r.notes, "the registry event log is not available on this platform; no writers listed")
		return
	}
	rl, err := r.deps.StartRegistryLog()
	if err != nil {
		r.deps.Log("session %s: registry log not started: %v", id, err)
		r.notes = append(r.notes, "the registry event log could not start, no writers listed: "+err.Error())
		return
	}
	rl.Watch(pid, at)
	r.rl = rl
	r.deps.Log("session %s: registry log started", id)
}

// stopLog ends the registry log; the result is nil when none ran.
func (r *Runner) stopLog() (*reglog.Result, error) {
	if r.rl == nil {
		return nil, nil
	}
	res, err := r.rl.Finish()
	r.rl = nil
	return &res, err
}

func (r *Runner) startFolderLog(id string, pid uint32, at time.Time) {
	r.flog = nil
	if !r.deps.FolderLog || r.deps.FolderSetup == nil || r.deps.Folders == nil {
		return
	}
	if r.deps.StartFolderLog == nil {
		r.notes = append(r.notes, "the folder event log is not available on this platform; no folder creators listed")
		return
	}
	fl, err := r.deps.StartFolderLog()
	if err != nil {
		r.deps.Log("session %s: folder log not started: %v", id, err)
		r.notes = append(r.notes, "the folder event log could not start, no folder creators listed: "+err.Error())
		return
	}
	fl.Watch(pid, at)
	r.flog = fl
	r.deps.Log("session %s: folder log started", id)
}

// stopFolderLog ends the folder log; the result is nil when none ran.
func (r *Runner) stopFolderLog() (*filelog.Result, error) {
	if r.flog == nil {
		return nil, nil
	}
	res, err := r.flog.Finish()
	r.flog = nil
	return &res, err
}

// Tick ends a finished session and writes its report. It returns the report
// directory when one was written.
func (r *Runner) Tick(ctx context.Context, now time.Time) (string, error) {
	s := r.tracker.Tick(now)
	if s == nil {
		return "", nil
	}
	return r.finish(ctx, s)
}

// Stop ends a running session at once (service shutdown, stop button).
func (r *Runner) Stop(ctx context.Context, now time.Time, note string) (string, error) {
	s := r.tracker.Abort(now, note)
	if s == nil {
		return "", nil
	}
	return r.finish(ctx, s)
}

func (r *Runner) finish(ctx context.Context, s *detect.Session) (string, error) {
	if !r.beginOK || r.before == nil {
		_, _ = r.stopLog()
		_, _ = r.stopFolderLog()
		return "", nil
	}
	r.beginOK = false
	before := r.before
	r.before = nil
	r.deps.Log("session %s: ends (%s), taking second snapshot", s.ID, s.EndNote)

	fl := r.fl
	r.fl = nil
	type compared struct {
		res folders.Result
		err error
	}
	folderDone := make(chan compared, 1)
	if fl != nil {
		go func() {
			lctx, cancel := context.WithTimeout(ctx, r.deps.FolderSetup.Limit)
			defer cancel()
			res, err := fl.Compare(lctx, r.deps.Folders(true))
			folderDone <- compared{res, err}
		}()
	}
	after, err := snapshot.Take(ctx, r.deps.Saver, filepath.Join(r.deps.WorkDir, s.ID, "after"), r.targets)
	var fres *compared
	if fl != nil {
		c := <-folderDone
		fres = &c
	}
	// The log runs until the second snapshot is complete, so late writes
	// are attributed too.
	logRes, logErr := r.stopLog()
	flogRes, flogErr := r.stopFolderLog()
	if err != nil {
		return "", fmt.Errorf("session %s: second snapshot: %w", s.ID, err)
	}
	if !r.deps.KeepHives {
		defer func() {
			_ = before.Remove()
			_ = after.Remove()
			_ = os.RemoveAll(filepath.Join(r.deps.WorkDir, s.ID))
		}()
	}
	notes := append(append([]string(nil), r.notes...), after.Warnings...)

	var kept, filtered []hivediff.Change
	var hives []report.Hive
	mounts := make([]string, 0, len(before.Files))
	for m := range before.Files {
		mounts = append(mounts, m)
	}
	sort.Strings(mounts)
	for _, m := range mounts {
		af, ok := after.Files[m]
		if !ok {
			notes = append(notes, m+": no second snapshot (user logged off?), not compared")
			continue
		}
		b, err := hive.Open(before.Files[m])
		if err != nil {
			return "", err
		}
		a, err := hive.Open(af)
		if err != nil {
			return "", err
		}
		cs, err := hivediff.Diff(b, a, m)
		if err != nil {
			return "", fmt.Errorf("%s: %w", m, err)
		}
		k, n := r.filter.Split(cs)
		kept, filtered = append(kept, k...), append(filtered, n...)
		hives = append(hives, report.Hive{Mount: m, Before: filepath.Base(before.Files[m]), After: filepath.Base(af)})
	}

	rep := report.New(r.deps.Version, report.Session{
		ID: s.ID, Rule: s.Rule, Started: s.Started.UTC(), Ended: s.Ended.UTC(), Processes: members(s),
	}, hives, kept, filtered)
	if logRes != nil {
		reglog.Attribute(rep, *logRes)
		if logErr != nil {
			notes = append(notes, "the registry event log failed during the session, writers may be missing: "+logErr.Error())
		}
		if l := rep.RegistryLog; l.EventsLost > 0 || l.BuffersLost > 0 {
			notes = append(notes, fmt.Sprintf("the registry event log lost %d events and %d buffers; some changes may have no writer listed",
				l.EventsLost, l.BuffersLost))
		}
	}
	if fres != nil {
		switch {
		case fres.err != nil:
			notes = append(notes, "the second folder listing failed, folders not compared: "+fres.err.Error())
		default:
			fs := r.deps.FolderSetup
			rep.Folders = report.NewFolders(fs.Config.Roots, fs.Config.Exclude, fres.res, fs.Filter)
			if fres.res.Incomplete {
				notes = append(notes, fmt.Sprintf("the second folder listing took longer than the limit (%s): new folders may be missing and deleted folders are not listed", fs.Limit))
			}
			r.deps.Log("session %s: %d new and %d deleted folders (%d filtered)", s.ID,
				len(fres.res.Added), len(fres.res.Deleted), len(rep.Folders.Noise))
			if flogRes != nil {
				filelog.Attribute(rep.Folders, rep.Session, *flogRes, r.deps.CanonPath)
				l := rep.Folders.Log
				r.deps.Log("session %s: folder log: %d new folders by session processes, %d listed, %d inside listed ones",
					s.ID, l.Watched, l.Attributed, l.Inside)
				if flogErr != nil {
					notes = append(notes, "the folder event log failed during the session, folder creators may be missing: "+flogErr.Error())
				}
				if l.EventsLost > 0 || l.BuffersLost > 0 {
					notes = append(notes, fmt.Sprintf("the folder event log lost %d events and %d buffers; some new folders may have no creator listed",
						l.EventsLost, l.BuffersLost))
				}
			}
		}
	}
	rep.Warnings = append(dedupe(notes), "session ended: "+s.EndNote)

	dir := filepath.Join(r.deps.ReportDir, s.ID)
	if err := WriteReport(rep, dir); err != nil {
		return "", err
	}
	r.deps.Log("session %s: report written to %s (%d changes, %d filtered)", s.ID, dir, len(kept), len(filtered))
	return dir, nil
}

func members(s *detect.Session) []report.Process {
	out := make([]report.Process, 0, len(s.Members))
	for _, m := range s.Members {
		out = append(out, report.Process{PID: m.PID, ParentPID: m.PPID, Image: m.Image,
			CommandLine: m.CommandLine, Started: m.Started.UTC(), Exited: m.Exited.UTC(), Joined: m.Reason})
	}
	return out
}

// WriteReport writes report.json, report.html, undo.reg and, when folders
// were listed, cleanup.ps1 into dir, each under a temporary name first and
// then renamed.
func WriteReport(r *report.Report, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := []struct {
		name  string
		write func(io.Writer) error
	}{
		{"report.html", r.WriteHTML},
		{"undo.reg", func(w io.Writer) error { _, err := w.Write(report.UndoFile(r.DiffChanges())); return err }},
		{"cleanup.ps1", func(w io.Writer) error { _, err := w.Write(report.CleanupScript(r)); return err }},
		{"report.json", r.WriteJSON}, // last: its presence marks a complete report
	}
	for _, f := range files {
		if f.name == "cleanup.ps1" && r.Folders == nil {
			continue
		}
		if err := writeAtomic(filepath.Join(dir, f.name), f.write); err != nil {
			return err
		}
	}
	return nil
}

func writeAtomic(path string, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := write(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// dedupe drops repeated notes (the same hive often fails in both snapshots).
func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
