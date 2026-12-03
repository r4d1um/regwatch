// SPDX-License-Identifier: MIT

package detect

import (
	"fmt"
	"time"
)

// EndWhen selects when a session is over.
type EndWhen string

const (
	// EndTree ends the session when every process of the tree has exited.
	EndTree EndWhen = "tree"
	// EndRoots ends it when the processes that matched a rule have exited,
	// even if children (e.g. a tray app the installer launched) keep running.
	EndRoots EndWhen = "roots"
)

// Config tunes the tracker; all of it is editable in the UI.
type Config struct {
	// Grace is how long to wait after the last process exited before the
	// second snapshot, so late writes (MSI server, services) are included.
	Grace time.Duration `json:"grace"`
	// MaxDuration ends a session that never finishes.
	MaxDuration time.Duration `json:"max_duration"`
	EndWhen     EndWhen       `json:"end_when"`
}

// DefaultConfig returns the defaults.
func DefaultConfig() Config {
	return Config{Grace: 15 * time.Second, MaxDuration: time.Hour, EndWhen: EndTree}
}

// Member is one process of a session.
type Member struct {
	Process
	Started time.Time
	Exited  time.Time
	Root    bool   // matched a rule itself
	Reason  string // why it belongs to the session
}

// Session is one monitored install.
type Session struct {
	ID      string
	Rule    string
	Started time.Time
	Ended   time.Time
	EndNote string
	Members []*Member
	byPID   map[uint32]*Member
	idle    time.Time // when the last relevant process exited
}

// Decision tells the caller what to do with a process start.
type Decision struct {
	// Begin: a new session starts with this process. The caller suspends the
	// process, takes the first snapshot and resumes it.
	Begin bool
	// Joined: the process was added to the running session.
	Joined bool
	Reason string
}

// Tracker turns process events into sessions. It is not safe for concurrent
// use; the service feeds it from one goroutine.
type Tracker struct {
	m      *Matcher
	cfg    Config
	active *Session
	seq    int
}

// NewTracker creates a tracker.
func NewTracker(m *Matcher, cfg Config) *Tracker {
	return &Tracker{m: m, cfg: cfg}
}

// Active returns the running session or nil.
func (t *Tracker) Active() *Session { return t.active }

// Start handles a process start at time at.
func (t *Tracker) Start(p Process, at time.Time) Decision {
	rule, hit := t.m.Match(p)
	if hit && rule.Action == Ignore {
		return Decision{Reason: "ignored by rule " + rule.Name}
	}
	if s := t.active; s != nil {
		if parent, ok := s.byPID[p.PPID]; ok && parent.Exited.IsZero() && !parent.Started.After(at) {
			s.add(p, at, false, fmt.Sprintf("child of %d", p.PPID))
			return Decision{Joined: true, Reason: "child of session process"}
		}
		if hit {
			s.add(p, at, true, "rule "+rule.Name)
			return Decision{Joined: true, Reason: "rule " + rule.Name + " while session active"}
		}
		return Decision{}
	}
	if !hit || rule.Action != Track {
		return Decision{}
	}
	t.seq++
	t.active = &Session{
		ID:      fmt.Sprintf("%s-%d", at.UTC().Format("20060102-150405"), t.seq),
		Rule:    rule.Name,
		Started: at,
		byPID:   map[uint32]*Member{},
	}
	t.active.add(p, at, true, "rule "+rule.Name)
	return Decision{Begin: true, Reason: "rule " + rule.Name}
}

func (s *Session) add(p Process, at time.Time, root bool, reason string) {
	m := &Member{Process: p, Started: at, Root: root, Reason: reason}
	s.Members = append(s.Members, m)
	s.byPID[p.PID] = m // a reused PID replaces the old, exited entry
	s.idle = time.Time{}
}

// Stop handles a process exit.
func (t *Tracker) Stop(pid uint32, at time.Time) {
	s := t.active
	if s == nil {
		return
	}
	m, ok := s.byPID[pid]
	if !ok || !m.Exited.IsZero() {
		return
	}
	m.Exited = at
	if s.running(t.cfg.EndWhen) == 0 {
		s.idle = at
	}
}

func (s *Session) running(w EndWhen) int {
	n := 0
	for _, m := range s.Members {
		if m.Exited.IsZero() && (w != EndRoots || m.Root) {
			n++
		}
	}
	return n
}

// Tick checks the end conditions. It returns the finished session (and
// forgets it) when it is time for the second snapshot.
func (t *Tracker) Tick(now time.Time) *Session {
	s := t.active
	if s == nil {
		return nil
	}
	switch {
	case !s.idle.IsZero() && now.Sub(s.idle) >= t.cfg.Grace:
		s.EndNote = "all processes exited"
		if t.cfg.EndWhen == EndRoots {
			s.EndNote = "all matched processes exited"
		}
	case t.cfg.MaxDuration > 0 && now.Sub(s.Started) >= t.cfg.MaxDuration:
		s.EndNote = fmt.Sprintf("maximum duration %s reached", t.cfg.MaxDuration)
	default:
		return nil
	}
	s.Ended = now
	t.active = nil
	return s
}

// Abort ends the running session immediately (e.g. the user pressed stop in
// the UI or the service shuts down).
func (t *Tracker) Abort(now time.Time, note string) *Session {
	s := t.active
	if s == nil {
		return nil
	}
	s.Ended, s.EndNote = now, note
	t.active = nil
	return s
}
