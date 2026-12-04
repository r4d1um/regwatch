// SPDX-License-Identifier: MIT

// Package pidwin keeps the time windows in which processes belong to a
// session, plus a ring of recent events of processes that do not (yet).
//
// The ETW logs (registry, folders) report events of every process, and a
// child's events can arrive before its start event reached the session
// tracker. So the last events of unwatched processes stay in the ring and are
// replayed when the process joins; when a process exits, later events (the
// PID was reused) no longer count.
//
// A Set is not safe for concurrent use; its owner locks around it.
package pidwin

import "time"

// Slack allows for coarse timestamps between the process trace session and
// the session that delivers the events.
const Slack = 50 * time.Millisecond

type window struct{ from, to time.Time }

func (w window) has(t time.Time) bool {
	return !t.Before(w.from.Add(-Slack)) && (w.to.IsZero() || !t.After(w.to.Add(Slack)))
}

type item[E any] struct {
	e    E
	pid  uint32
	at   time.Time
	done bool
}

// Set holds the windows and the replay ring for events of type E.
type Set[E any] struct {
	watched map[uint32][]window
	ring    []item[E]
	next    int
}

// New returns a set whose ring holds ring events (0: no replay).
func New[E any](ring int) *Set[E] {
	return &Set[E]{watched: map[uint32][]window{}, ring: make([]item[E], 0, ring)}
}

// Watch opens a window for pid from from and calls replay, oldest first,
// for the held events of pid inside it. It returns false (and replays
// nothing) when pid already has an open window.
func (s *Set[E]) Watch(pid uint32, from time.Time, replay func(E)) bool {
	ws := s.watched[pid]
	for _, w := range ws {
		if w.to.IsZero() {
			return false
		}
	}
	w := window{from: from}
	s.watched[pid] = append(ws, w)
	n := len(s.ring)
	for i := range n {
		it := &s.ring[(s.next+i)%n] // oldest first once the ring is full
		if !it.done && it.pid == pid && w.has(it.at) {
			it.done = true // never replay twice
			replay(it.e)
		}
	}
	return true
}

// Unwatch closes the open window of pid at to. It returns false when pid
// had no open window.
func (s *Set[E]) Unwatch(pid uint32, to time.Time) bool {
	ws := s.watched[pid]
	open := false
	for i := range ws {
		if ws[i].to.IsZero() {
			ws[i].to, open = to, true
		}
	}
	return open
}

// Watched reports whether pid belonged to the session at t.
func (s *Set[E]) Watched(pid uint32, t time.Time) bool {
	for _, w := range s.watched[pid] {
		if w.has(t) {
			return true
		}
	}
	return false
}

// Hold keeps an event of an unwatched process for a later Watch. Events of
// PID 0 are not kept.
func (s *Set[E]) Hold(e E, pid uint32, at time.Time) {
	if cap(s.ring) == 0 || pid == 0 {
		return
	}
	it := item[E]{e: e, pid: pid, at: at}
	if len(s.ring) < cap(s.ring) {
		s.ring = append(s.ring, it)
		return
	}
	s.ring[s.next] = it
	s.next = (s.next + 1) % len(s.ring)
}
