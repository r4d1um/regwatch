// SPDX-License-Identifier: MIT

// Package reglogtest provides a scripted registry event source and a script
// of the writes behind hivetest.InstallScenario, so the registry log is
// tested and demonstrated without Windows.
package reglogtest

import (
	"context"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/hive/hivetest"
)

// Source emits Events, then reports ready and waits for cancellation.
// Events of processes the session watches only later are replayed from the
// collector's ring, as on Windows.
type Source struct {
	Events []etw.RegEvent
	Lost   uint32
	Err    error // returned from Run right away (a source that fails to start)

	ready   func()
	stopped func(etw.RegistryStats)
}

// New returns a reglog.NewSource for a copy of s.
func (s Source) New() func(ready func(), stopped func(etw.RegistryStats)) etw.RegistrySource {
	return func(ready func(), stopped func(etw.RegistryStats)) etw.RegistrySource {
		c := s
		c.ready, c.stopped = ready, stopped
		return &c
	}
}

// Run implements etw.RegistrySource.
func (s *Source) Run(ctx context.Context, emit func(etw.RegEvent)) error {
	if s.Err != nil {
		return s.Err
	}
	for _, e := range s.Events {
		emit(e)
	}
	s.ready()
	<-ctx.Done()
	if s.stopped != nil {
		s.stopped(etw.RegistryStats{Events: uint64(len(s.Events)), EventsLost: s.Lost})
	}
	return nil
}

// Script builds events with increasing key objects.
type Script struct {
	Events []etw.RegEvent
	obj    uint64
}

// Open opens (or with create, creates) rel below base (0 = absolute name)
// and returns the new key object.
func (s *Script) Open(at time.Time, pid uint32, base uint64, rel string, create bool) uint64 {
	s.obj += 0x40
	e := etw.RegEvent{Op: etw.RegOpenKey, Time: at, PID: pid, BaseObject: base, KeyObject: 0xffffa000_00000000 + s.obj, RelativeName: rel}
	if create {
		e.Op, e.Disposition = etw.RegCreateKey, etw.RegCreatedNewKey
	}
	s.Events = append(s.Events, e)
	return e.KeyObject
}

// Set sets a value on an open key.
func (s *Script) Set(at time.Time, pid uint32, key uint64, value string) {
	s.Events = append(s.Events, etw.RegEvent{Op: etw.RegSetValue, Time: at, PID: pid, KeyObject: key, ValueName: value})
}

// DeleteValue deletes a value of an open key.
func (s *Script) DeleteValue(at time.Time, pid uint32, key uint64, value string) {
	s.Events = append(s.Events, etw.RegEvent{Op: etw.RegDeleteValue, Time: at, PID: pid, KeyObject: key, ValueName: value})
}

// DeleteKey deletes an open key.
func (s *Script) DeleteKey(at time.Time, pid uint32, key uint64) {
	s.Events = append(s.Events, etw.RegEvent{Op: etw.RegDeleteKey, Time: at, PID: pid, KeyObject: key})
}

// Scenario PIDs, the same as in tools/demoreport and the session tests.
const (
	PIDSetup      = 4120 // WidgetSetup.exe
	PIDMsiClient  = 4188 // msiexec /i
	PIDMsiServer  = 5040 // MsiExec -Embedding (custom action server)
	PIDOther      = 1200 // a process outside the session
	PIDLateWriter = 912  // msiexec /V, joins late
)

// InstallScenario returns the writes behind hivetest.InstallScenario,
// starting at t0 (the session start): the setup writes its own keys, the
// MSI custom action server registers the service and the uninstall entry,
// a handle opened before the log started makes a partial path, an unrelated
// process touches noise, and one write leaves no change.
func InstallScenario(t0 time.Time) []etw.RegEvent {
	at := func(sec float64) time.Time { return t0.Add(time.Duration(sec * float64(time.Second))) }
	var s Script

	// WidgetSetup.exe: HKLM\SOFTWARE\Contoso.
	hklm := s.Open(at(1), PIDSetup, 0, `\REGISTRY\MACHINE`, false)
	w := s.Open(at(1.1), PIDSetup, hklm, `SOFTWARE\Contoso\Widget`, true)
	for _, v := range []string{"InstallDir", "Version", "Telemetry"} {
		s.Set(at(1.2), PIDSetup, w, v)
	}
	s.Set(at(1.25), PIDSetup, w, "Version") // written twice
	pl := s.Open(at(1.3), PIDSetup, w, `Plugins`, true)
	s.Set(at(1.3), PIDSetup, pl, "Enabled")
	beta := s.Open(at(1.4), PIDSetup, hklm, `SOFTWARE\Contoso\WidgetBeta`, false)
	s.DeleteKey(at(1.5), PIDSetup, beta)
	// SharedDLLs through a handle opened before the log: partial path.
	s.Set(at(1.6), PIDSetup, 0xffffb000_00001000, `C:\Program Files\Common Files\Contoso\core.dll`)
	s.Events[len(s.Events)-1].KeyName = `Microsoft\Windows\CurrentVersion\SharedDLLs`
	// User hive, through the HKCU handle.
	hkcu := s.Open(at(1.7), PIDSetup, 0, `\REGISTRY\USER\`+hivetest.SampleSID, false)
	sw := s.Open(at(1.75), PIDSetup, hkcu, `Software`, true) // RegCreateKeyEx creates one level at a time
	s.Events[len(s.Events)-1].Disposition = etw.RegOpenedExistingKey
	co := s.Open(at(1.76), PIDSetup, sw, `Contoso`, true)
	wi := s.Open(at(1.77), PIDSetup, co, `Widget`, true)
	st := s.Open(at(1.8), PIDSetup, wi, `Settings`, true)
	s.Set(at(1.8), PIDSetup, st, "FirstRun")
	s.Set(at(1.8), PIDSetup, st, "Language")
	uenv := s.Open(at(1.85), PIDSetup, hkcu, `Environment`, false)
	s.Set(at(1.85), PIDSetup, uenv, "Path")
	s.DeleteValue(at(1.86), PIDSetup, uenv, "WIDGET_BETA_HOME")
	s.Set(at(1.9), PIDSetup, st, "Cache") // written and deleted again: no change
	s.DeleteValue(at(1.95), PIDSetup, st, "Cache")

	// msiexec /i: file associations in HKLM\SOFTWARE\Classes.
	cls := s.Open(at(3.5), PIDMsiClient, 0, `\REGISTRY\MACHINE\SOFTWARE\Classes`, false)
	ext := s.Open(at(3.6), PIDMsiClient, cls, `.wdg`, true)
	s.Set(at(3.6), PIDMsiClient, ext, "")
	doc := s.Open(at(3.7), PIDMsiClient, cls, `Contoso.Widget.Document`, true)
	s.Set(at(3.7), PIDMsiClient, doc, "")
	k := doc
	for _, sub := range []string{"shell", "open", "command"} {
		k = s.Open(at(3.8), PIDMsiClient, k, sub, true)
	}
	s.Set(at(3.8), PIDMsiClient, k, "")

	// MSI custom action server: run key, uninstall entry, service.
	run := s.Open(at(21), PIDMsiServer, 0, `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, false)
	s.Set(at(21.1), PIDMsiServer, run, "ContosoWidgetTray")
	s.DeleteValue(at(21.2), PIDMsiServer, run, "ContosoUpdaterOld")
	un := s.Open(at(22), PIDMsiServer, 0,
		`\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{0F6A1C34-6B1E-4E58-9C1D-2A51D8C1A001}`, true)
	for _, v := range []string{"DisplayName", "DisplayVersion", "Publisher", "UninstallString", "EstimatedSize"} {
		s.Set(at(22.1), PIDMsiServer, un, v)
	}
	svc := s.Open(at(23), PIDMsiServer, 0, `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\ContosoWidgetSvc`, true)
	for _, v := range []string{"ImagePath", "Start", "Type", "ObjectName", "DisplayName"} {
		s.Set(at(23.1), PIDMsiServer, svc, v)
	}

	env := s.Open(at(24), PIDMsiServer, 0, `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Session Manager\Environment`, false)
	s.Set(at(24.1), PIDMsiServer, env, "Path")
	s.Set(at(24.2), PIDMsiServer, env, "CONTOSO_HOME")

	// Outside the session: noise and a write after the PID was reused.
	rng := s.Open(at(30), PIDOther, 0, `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography\RNG`, false)
	s.Set(at(30.1), PIDOther, rng, "Seed")
	late := s.Open(at(90), PIDMsiServer, 0, `\REGISTRY\MACHINE\SOFTWARE\Contoso\Widget`, false)
	s.Set(at(90.1), PIDMsiServer, late, "Version") // PID 5040 exited at 40 s: not the session's
	return s.Events
}
