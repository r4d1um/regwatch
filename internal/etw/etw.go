// SPDX-License-Identifier: MIT

// Package etw delivers process start and exit events from Event Tracing for
// Windows (provider Microsoft-Windows-Kernel-Process). It runs in user mode:
// no kernel driver, no driver signing, no risk of a blue screen.
package etw

import (
	"context"
	"errors"
	"time"
)

// ErrAccessDenied is returned when the process may not start a trace
// session (it needs administrator rights or LocalSystem).
var ErrAccessDenied = errors.New("etw: starting a trace session needs administrator rights")

// Kind is the event type.
type Kind int

const (
	// ProcessStart is sent when a process was created.
	ProcessStart Kind = iota + 1
	// ProcessStop is sent when a process exited.
	ProcessStop
)

// Event is one process event.
type Event struct {
	Kind        Kind
	Time        time.Time
	PID, PPID   uint32
	Image       string // full NT or DOS path of the executable
	CommandLine string // read from the process right after the start event
}

// Source streams events until ctx is cancelled.
type Source interface {
	Run(ctx context.Context, emit func(Event)) error
}
