// SPDX-License-Identifier: MIT

// Package session wires the parts together: process events go to the
// tracker; when a session begins the installer is suspended, the first
// snapshot is taken and the installer resumed; when it ends the second
// snapshot is taken, diffed against the first and written as a report.
// All side effects come in through Deps, so the flow is tested on Linux.
package session

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
	"github.com/r4d1um/regwatch/internal/hive"
	"github.com/r4d1um/regwatch/internal/hivediff"
	"github.com/r4d1um/regwatch/internal/noise"
	"github.com/r4d1um/regwatch/internal/proc"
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
		}
		return
	}
	s := r.tracker.Active()
	r.deps.Log("session %s: begins with pid %d (%s), %s", s.ID, p.PID, p.Image, d.Reason)
	r.notes, r.beginOK = nil, false

	resume, err := r.deps.Suspend(p.PID)
	if err != nil {
		// Still useful: changes the installer made in the few milliseconds
		// before the snapshot will be missing; the report says so.
		r.notes = append(r.notes, "could not suspend the installer; changes made before the first snapshot may be missing: "+err.Error())
	}
	users, err := r.deps.Users()
	if err != nil {
		r.notes = append(r.notes, "could not list user hives: "+err.Error())
	}
	r.targets = snapshot.Targets(users)
	r.before, err = snapshot.Take(ctx, r.deps.Saver, filepath.Join(r.deps.WorkDir, s.ID, "before"), r.targets)
	if resume != nil {
		if rerr := resume(); rerr != nil {
			r.deps.Log("session %s: RESUME FAILED: %v", s.ID, rerr)
		}
	}
	if err != nil {
		r.deps.Log("session %s: first snapshot failed: %v", s.ID, err)
		r.tracker.Abort(at, "first snapshot failed")
		return
	}
	r.notes = append(r.notes, r.before.Warnings...)
	r.beginOK = true
}

// Active returns the running session or nil.
func (r *Runner) Active() *detect.Session { return r.tracker.Active() }

// ProcessStopped handles an exit event.
func (r *Runner) ProcessStopped(pid uint32, at time.Time) { r.tracker.Stop(pid, at) }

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
		return "", nil
	}
	r.beginOK = false
	before := r.before
	r.before = nil
	r.deps.Log("session %s: ends (%s), taking second snapshot", s.ID, s.EndNote)

	after, err := snapshot.Take(ctx, r.deps.Saver, filepath.Join(r.deps.WorkDir, s.ID, "after"), r.targets)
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

// WriteReport writes report.json, report.html and undo.reg into dir, each
// under a temporary name first and then renamed.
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
		{"report.json", r.WriteJSON}, // last: its presence marks a complete report
	}
	for _, f := range files {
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
