// SPDX-License-Identifier: MIT

package reglog

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
)

// NewSource builds the event source for one log; it calls ready once events
// flow and stopped with the trace statistics when it ends.
type NewSource func(ready func(), stopped func(etw.RegistryStats)) etw.RegistrySource

// Log is a running registry log.
type Log struct {
	c      *Collector
	cancel context.CancelFunc
	done   chan error
	stats  chan etw.RegistryStats
}

// Start runs a new source and waits until it delivers events (at most
// wait). The log runs until Finish.
func Start(newSource NewSource, wait time.Duration) (*Log, error) {
	ctx, cancel := context.WithCancel(context.Background())
	l := &Log{c: New(), cancel: cancel, done: make(chan error, 1), stats: make(chan etw.RegistryStats, 1)}
	ready := make(chan struct{})
	src := newSource(func() { close(ready) }, func(s etw.RegistryStats) {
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
			err = errors.New("registry event source ended")
		}
		return nil, err
	case <-time.After(wait):
		cancel()
		return nil, fmt.Errorf("registry event source not ready after %s", wait)
	}
}

// Watch adds a session process; see Collector.Watch.
func (l *Log) Watch(pid uint32, from time.Time) { l.c.Watch(pid, from) }

// Unwatch ends a session process; see Collector.Unwatch.
func (l *Log) Unwatch(pid uint32, to time.Time) { l.c.Unwatch(pid, to) }

// Finish stops the source and returns the writes. err is set when the
// source failed while the session ran; the writes up to then are still
// returned.
func (l *Log) Finish() (Result, error) {
	l.cancel()
	var err error
	select {
	case err = <-l.done:
	case <-time.After(10 * time.Second):
		err = errors.New("registry event source did not stop")
	}
	select {
	case s := <-l.stats:
		l.c.SetLost(s.EventsLost, s.BuffersLost)
	default:
	}
	return l.c.Result(), err
}
