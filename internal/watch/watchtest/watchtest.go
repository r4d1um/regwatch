// SPDX-License-Identifier: MIT

// Package watchtest provides fakes for running the watch loop without
// Windows: a settable clock, session dependencies that write the sample
// install scenario instead of calling "reg save", and process events.
package watchtest

import (
	"sync"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/folders/folderstest"
	"github.com/r4d1um/regwatch/internal/hive/hivetest"
	"github.com/r4d1um/regwatch/internal/proc"
	"github.com/r4d1um/regwatch/internal/session"
)

// Clock is a fake time source, safe for concurrent use.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock starts at t.
func NewClock(t time.Time) *Clock { return &Clock{t: t} }

// Now returns the current fake time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Set moves the clock to t.
func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// Deps returns session dependencies backed by the sample install scenario.
func Deps(reportDir, workDir string, log func(string, ...any)) session.Deps {
	return session.Deps{
		Suspend:   func(uint32) (proc.ResumeFunc, error) { return func() error { return nil }, nil },
		Saver:     hivetest.NewScenarioSaver(hivetest.InstallScenario()),
		Users:     func() ([]string, error) { return []string{hivetest.SampleSID}, nil },
		Log:       log,
		Version:   "test",
		ReportDir: reportDir,
		WorkDir:   workDir,
		Folders:   folderstest.InstallScenario().Lister,
	}
}

// Setup is the image of the sample installer (matches rule "setup-exe").
const Setup = `C:\Users\ops\Downloads\WidgetSetup.exe`

// Start returns a process start event.
func Start(at time.Time, pid, ppid uint32, image, cmd string) etw.Event {
	return etw.Event{Kind: etw.ProcessStart, Time: at, PID: pid, PPID: ppid, Image: image, CommandLine: cmd}
}

// Stop returns a process exit event.
func Stop(at time.Time, pid uint32) etw.Event {
	return etw.Event{Kind: etw.ProcessStop, Time: at, PID: pid}
}
