// SPDX-License-Identifier: MIT

// Package filelog collects the folders that the processes of a session
// created (ETW Microsoft-Windows-Kernel-File, see etw.KernelFile) and
// attributes the new folders of a report to those processes.
//
// It works like internal/reglog: the provider reports folders of every
// process, so events of processes that are not (yet) watched stay in a
// ring and are replayed when the process joins.
package filelog

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/pidwin"
)

// Limits. Folder creations are far rarer than registry writes.
const (
	DefaultMaxCreates = 50000
	DefaultRing       = 16384
)

// Stats counts what the collector saw.
type Stats struct {
	Events      uint64 // all Kernel-File events (from the source)
	DirCreates  uint64 // folder create requests, all processes
	Created     uint64 // new folders, all processes
	Watched     int    // new folders of watched processes (kept + dropped)
	Dropped     int    // beyond MaxCreates
	EventsLost  uint32
	BuffersLost uint32
}

// Result is the outcome of one session's log.
type Result struct {
	Creates []etw.DirCreated
	Stats   Stats
}

// Collector is safe for concurrent use.
type Collector struct {
	MaxCreates int

	mu      sync.Mutex
	set     *pidwin.Set[etw.DirCreated]
	creates []etw.DirCreated
	st      Stats
}

// New returns a collector with the default limits.
func New() *Collector { return NewSized(DefaultRing) }

// NewSized returns a collector whose replay ring holds ring events.
func NewSized(ring int) *Collector {
	return &Collector{MaxCreates: DefaultMaxCreates, set: pidwin.New[etw.DirCreated](ring)}
}

// Watch adds a process that started at from; its held folders inside the
// window are processed now.
func (c *Collector) Watch(pid uint32, from time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.set.Watch(pid, from, c.keep)
}

// Unwatch ends the window of a process that exited at to; replayed folders
// with a later time (PID reused) are dropped again.
func (c *Collector) Unwatch(pid uint32, to time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.set.Unwatch(pid, to) {
		return
	}
	limit := to.Add(pidwin.Slack)
	kept := c.creates[:0]
	for _, d := range c.creates {
		if d.PID == pid && d.Time.After(limit) && !c.set.Watched(pid, d.Time) {
			c.st.Watched--
			continue
		}
		kept = append(kept, d)
	}
	c.creates = kept
}

// Add handles one created folder.
func (c *Collector) Add(d etw.DirCreated) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.set.Watched(d.PID, d.Time) {
		c.keep(d)
		return
	}
	c.set.Hold(d, d.PID, d.Time)
}

func (c *Collector) keep(d etw.DirCreated) {
	if len(c.creates) >= c.MaxCreates {
		c.st.Dropped++
		return
	}
	c.st.Watched++
	c.creates = append(c.creates, d)
}

// SetStats records the trace session's counters.
func (c *Collector) SetStats(s etw.FileStats) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st.Events, c.st.DirCreates, c.st.Created = s.Events, s.DirCreates, s.Created
	c.st.EventsLost, c.st.BuffersLost = s.EventsLost, s.BuffersLost
}

// Result returns a copy of the kept folders and the statistics.
func (c *Collector) Result() Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Result{Creates: append([]etw.DirCreated(nil), c.creates...), Stats: c.st}
}

// NewSource builds the event source for one log; it calls ready once events
// flow and stopped with the trace statistics when it ends.
type NewSource func(ready func(), stopped func(etw.FileStats)) etw.FileSource

// Log is a running folder log.
type Log struct {
	c      *Collector
	cancel context.CancelFunc
	done   chan error
	stats  chan etw.FileStats
}

// Start runs a new source and waits until it delivers events (at most
// wait). The log runs until Finish.
func Start(newSource NewSource, wait time.Duration) (*Log, error) {
	ctx, cancel := context.WithCancel(context.Background())
	l := &Log{c: New(), cancel: cancel, done: make(chan error, 1), stats: make(chan etw.FileStats, 1)}
	ready := make(chan struct{})
	src := newSource(func() { close(ready) }, func(s etw.FileStats) {
		select {
		case l.stats <- s:
		default:
		}
	})
	go func() { l.done <- src.Run(ctx, l.c.Add) }()
	select {
	case <-ready:
		return l, nil
	case err := <-l.done:
		cancel()
		if err == nil {
			err = errors.New("folder event source ended")
		}
		return nil, err
	case <-time.After(wait):
		cancel()
		return nil, fmt.Errorf("folder event source not ready after %s", wait)
	}
}

// Watch adds a session process; see Collector.Watch.
func (l *Log) Watch(pid uint32, from time.Time) { l.c.Watch(pid, from) }

// Unwatch ends a session process; see Collector.Unwatch.
func (l *Log) Unwatch(pid uint32, to time.Time) { l.c.Unwatch(pid, to) }

// Finish stops the source and returns the folders. err is set when the
// source failed while the session ran; the folders up to then are still
// returned.
func (l *Log) Finish() (Result, error) {
	l.cancel()
	var err error
	select {
	case err = <-l.done:
	case <-time.After(10 * time.Second):
		err = errors.New("folder event source did not stop")
	}
	select {
	case s := <-l.stats:
		l.c.SetStats(s)
	default:
	}
	return l.c.Result(), err
}
