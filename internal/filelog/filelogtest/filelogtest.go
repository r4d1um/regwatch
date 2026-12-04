// SPDX-License-Identifier: MIT

// Package filelogtest provides a scripted folder event source and the
// folders behind folderstest.InstallScenario, so the folder log is tested
// and demonstrated without Windows.
package filelogtest

import (
	"context"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/reglog/reglogtest"
)

// Source emits Events, then reports ready and waits for cancellation.
type Source struct {
	Events []etw.DirCreated
	Lost   uint32
	Err    error // returned from Run right away

	ready   func()
	stopped func(etw.FileStats)
}

// New returns a filelog.NewSource for a copy of s.
func (s Source) New() func(ready func(), stopped func(etw.FileStats)) etw.FileSource {
	return func(ready func(), stopped func(etw.FileStats)) etw.FileSource {
		c := s
		c.ready, c.stopped = ready, stopped
		return &c
	}
}

// Run implements etw.FileSource.
func (s *Source) Run(ctx context.Context, emit func(etw.DirCreated)) error {
	if s.Err != nil {
		return s.Err
	}
	for _, e := range s.Events {
		emit(e)
	}
	s.ready()
	<-ctx.Done()
	if s.stopped != nil {
		n := uint64(len(s.Events))
		// Made-up but plausible totals: every new folder comes with many
		// file opens of the whole system.
		s.stopped(etw.FileStats{Events: 40*n + 18_000, DirCreates: 3*n + 120, Created: n + 9, EventsLost: s.Lost})
	}
	return nil
}

// InstallScenario returns the folders behind folderstest.InstallScenario,
// starting at t0 (the session start), with the PIDs of
// reglogtest.InstallScenario: the setup extracts to Temp and fills the
// package cache, msiexec creates the program folders one level at a time,
// a process outside the session creates the Roaming\Contoso folder (so
// only a partial creator is known), and two folders leave no listed change.
func InstallScenario(t0 time.Time) []etw.DirCreated {
	at := func(sec float64) time.Time { return t0.Add(time.Duration(sec * float64(time.Second))) }
	d := func(sec float64, pid uint32, path string) etw.DirCreated {
		return etw.DirCreated{Time: at(sec), PID: pid, Path: path}
	}
	const (
		setup  = reglogtest.PIDSetup
		client = reglogtest.PIDMsiClient
		server = reglogtest.PIDLateWriter // msiexec /V: the service that installs
		action = reglogtest.PIDMsiServer
		other  = reglogtest.PIDOther
	)
	return []etw.DirCreated{
		d(0.5, setup, `C:\Users\ops\AppData\Local\Temp\{8B2F7C11-3E5D-4A90-B6C2-7D1E9F0A4C55}`),
		d(0.6, setup, `C:\Users\ops\AppData\Local\Temp\WidgetSetup.tmp`), // removed again
		d(1.0, setup, `C:\ProgramData\Package Cache`),
		d(1.0, setup, `C:\ProgramData\Package Cache\{0F6A1C34-6B1E-4E58-9C1D-2A51D8C1A001}v2.1.0`),
		d(3.4, client, `C:\Users\ops\AppData\Local\Contoso\Widget`),
		d(3.4, client, `C:\Users\ops\AppData\Local\Contoso\Widget\Logs`),
		d(5.0, server, `C:\Config.Msi`),
		d(5.2, server, `C:\Program Files\Contoso\Widget`),
		d(5.2, server, `C:\Program Files\Contoso\Widget\plugins`),
		d(5.2, server, `C:\Program Files\Contoso\Widget\plugins\pdf`),
		d(5.2, server, `C:\Program Files\Contoso\Widget\plugins\csv`),
		d(5.3, server, `C:\Program Files\Contoso\Widget\locales`),
		d(5.4, server, `C:\ProgramData\Contoso`),
		d(5.4, server, `C:\ProgramData\Contoso\Widget`),
		d(5.4, server, `C:\ProgramData\Contoso\Widget\cache`),
		d(5.6, server, `C:\Users\ops\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Contoso Widget`),
		d(9.0, other, `C:\Users\ops\AppData\Roaming\Contoso`),
		d(9.1, setup, `C:\Users\ops\AppData\Roaming\Contoso\Widget`),
		d(21.0, action, `C:\Windows\Temp\MSI4F2A.tmp`), // excluded root
		d(30.0, other, `C:\ProgramData\Microsoft\Windows\WER\ReportArchive`),
	}
}
