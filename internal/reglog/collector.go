// SPDX-License-Identifier: MIT

// Package reglog turns registry events (ETW Microsoft-Windows-Kernel-Registry)
// into a list of writes by the processes of a session, and attributes the
// changes of a report to those processes.
//
// Events name keys in two steps: create and open events give a name relative
// to a base key object, writes only give the key object. The collector keeps
// a map from key object to path for the watched processes; a key whose base
// was opened before the log started keeps only the part of the path it saw
// and is matched by that trailing part.
//
// The provider reports writes of every process, and a child process can
// write before its start event reached the session tracker. So the last
// events of processes that are not (yet) watched stay in a ring buffer and
// are replayed when the process joins.
package reglog

import (
	"sync"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
)

// Write is one successful registry write of a watched process.
type Write struct {
	Time    time.Time
	PID     uint32
	Op      etw.RegOp // RegCreateKey (new keys), RegDeleteKey, RegSetValue, RegDeleteValue
	Key     string    // report form; "" when unknown
	Partial bool      // Key is only the trailing part of the path
	Value   string    // value name of set/delete value ("" = default value)
}

// Stats counts what the collector saw.
type Stats struct {
	Events      uint64 // all registry events
	Watched     uint64 // events of watched processes (incl. replayed)
	Writes      int    // writes kept
	Dropped     int    // writes beyond MaxWrites
	Unresolved  int    // writes whose key could not be named
	EventsLost  uint32 // reported by the trace session
	BuffersLost uint32 // real-time buffers the consumer did not read in time
}

// Result is the outcome of one session's log.
type Result struct {
	Writes []Write
	Stats  Stats
}

// Limits, chosen so a long session stays within a few tens of MB.
const (
	DefaultMaxWrites  = 50000
	DefaultMaxObjects = 100000 // key objects per generation (two are kept)
	DefaultRing       = 65536  // events of unwatched processes kept for replay
	// slack allows for coarse timestamps between the process and the
	// registry trace session.
	slack = 50 * time.Millisecond
)

type window struct{ from, to time.Time }

func (w window) has(t time.Time) bool {
	return !t.Before(w.from.Add(-slack)) && (w.to.IsZero() || !t.After(w.to.Add(slack)))
}

type keyObj struct {
	path    string
	partial bool
}

// Collector is safe for concurrent use: the trace callback adds events while
// the session runner watches processes.
type Collector struct {
	MaxWrites, MaxObjects int

	mu      sync.Mutex
	watched map[uint32][]window
	objs    map[uint64]keyObj
	oldObjs map[uint64]keyObj
	ring    []etw.RegEvent
	next    int
	writes  []Write
	st      Stats
}

// New returns a collector with the default limits.
func New() *Collector { return NewSized(DefaultRing) }

// NewSized returns a collector whose replay ring holds ring events.
func NewSized(ring int) *Collector {
	return &Collector{MaxWrites: DefaultMaxWrites, MaxObjects: DefaultMaxObjects,
		watched: map[uint32][]window{}, objs: map[uint64]keyObj{}, ring: make([]etw.RegEvent, 0, ring)}
}

// Watch adds a process that started at from. Its events since then that are
// still in the ring are processed now.
func (c *Collector) Watch(pid uint32, from time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ws := c.watched[pid]
	for _, w := range ws {
		if w.to.IsZero() {
			return // already watched
		}
	}
	w := window{from: from}
	c.watched[pid] = append(ws, w)
	n := len(c.ring)
	for i := range n {
		e := &c.ring[(c.next+i)%n] // oldest first once the ring is full
		if e.PID == pid && w.has(e.Time) {
			c.st.Watched++
			c.process(*e)
			e.PID = 0 // processed; never replay twice
		}
	}
}

// Unwatch ends the window of a process that exited at to. Events with a
// later time (the PID was reused) are ignored, and writes with a later time
// that were replayed from the ring are dropped again.
func (c *Collector) Unwatch(pid uint32, to time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ws := c.watched[pid]
	open := false
	for i := range ws {
		if ws[i].to.IsZero() {
			ws[i].to, open = to, true
		}
	}
	if !open {
		return
	}
	limit := to.Add(slack)
	kept := c.writes[:0]
	for _, w := range c.writes {
		if w.PID == pid && w.Time.After(limit) && !c.isWatched(pid, w.Time) {
			c.st.Writes--
			if w.Key == "" {
				c.st.Unresolved--
			}
			continue
		}
		kept = append(kept, w)
	}
	c.writes = kept
}

// Add handles one event.
func (c *Collector) Add(e etw.RegEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st.Events++
	if c.isWatched(e.PID, e.Time) {
		c.st.Watched++
		c.process(e)
		return
	}
	if cap(c.ring) == 0 || e.PID == 0 {
		return
	}
	if len(c.ring) < cap(c.ring) {
		c.ring = append(c.ring, e)
		return
	}
	c.ring[c.next] = e
	c.next = (c.next + 1) % len(c.ring)
}

func (c *Collector) isWatched(pid uint32, t time.Time) bool {
	for _, w := range c.watched[pid] {
		if w.has(t) {
			return true
		}
	}
	return false
}

// SetLost records the trace session's losses.
func (c *Collector) SetLost(events, buffers uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st.EventsLost, c.st.BuffersLost = events, buffers
}

// Result returns a copy of the writes and the statistics.
func (c *Collector) Result() Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Result{Writes: append([]Write(nil), c.writes...), Stats: c.st}
}

func (c *Collector) lookup(obj uint64) (keyObj, bool) {
	if o, ok := c.objs[obj]; ok {
		return o, true
	}
	o, ok := c.oldObjs[obj]
	return o, ok
}

func (c *Collector) remember(obj uint64, o keyObj) {
	if obj == 0 {
		return
	}
	if len(c.objs) >= c.MaxObjects {
		c.oldObjs, c.objs = c.objs, map[uint64]keyObj{}
	}
	c.objs[obj] = o
}

func (c *Collector) process(e etw.RegEvent) {
	if e.Status != 0 {
		return // failed operations change nothing
	}
	switch e.Op {
	case etw.RegCreateKey, etw.RegOpenKey:
		o, ok := c.name(e)
		if ok {
			c.remember(e.KeyObject, o)
		}
		if e.Op == etw.RegCreateKey && e.Disposition != etw.RegOpenedExistingKey {
			c.add(Write{Time: e.Time, PID: e.PID, Op: e.Op, Key: o.path, Partial: o.partial || !ok})
		}
	case etw.RegSetValue, etw.RegDeleteValue, etw.RegDeleteKey:
		o, ok := c.lookup(e.KeyObject)
		if !ok && e.KeyName != "" {
			o, ok = keyObj{path: normalize(e.KeyName), partial: !isAbs(e.KeyName)}, true
		}
		c.add(Write{Time: e.Time, PID: e.PID, Op: e.Op, Key: o.path, Partial: o.partial || !ok, Value: e.ValueName})
	}
}

// name works out the path a create or open event refers to.
func (c *Collector) name(e etw.RegEvent) (keyObj, bool) {
	rel := e.RelativeName
	if isAbs(rel) {
		return keyObj{path: normalize(rel)}, true
	}
	if e.BaseObject != 0 {
		if b, ok := c.lookup(e.BaseObject); ok {
			return keyObj{path: join(b.path, rel), partial: b.partial}, true
		}
	}
	if e.BaseName != "" {
		return keyObj{path: normalize(join(e.BaseName, rel)), partial: !isAbs(e.BaseName)}, true
	}
	if clean(rel) == "" {
		return keyObj{}, false
	}
	return keyObj{path: clean(rel), partial: true}, true
}

func (c *Collector) add(w Write) {
	if w.Key == "" {
		c.st.Unresolved++
	}
	if len(c.writes) >= c.MaxWrites {
		c.st.Dropped++
		return
	}
	c.writes = append(c.writes, w)
	c.st.Writes++
}
