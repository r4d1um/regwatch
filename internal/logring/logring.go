// SPDX-License-Identifier: MIT

// Package logring keeps the last log lines in memory for the web UI and
// passes every line on to a writer (console or log file).
package logring

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// Line is one log entry.
type Line struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// Ring is a fixed-size log buffer. It is safe for concurrent use.
type Ring struct {
	mu    sync.Mutex
	lines []Line
	next  int
	full  bool
	out   io.Writer
	now   func() time.Time
}

// New keeps the last n lines and writes each line to out (may be nil).
func New(n int, out io.Writer) *Ring {
	if n < 1 {
		n = 1
	}
	return &Ring{lines: make([]Line, n), out: out, now: time.Now}
}

// Printf formats and records one line.
func (r *Ring) Printf(format string, args ...any) {
	text := strings.TrimRight(fmt.Sprintf(format, args...), "\r\n")
	r.mu.Lock()
	defer r.mu.Unlock()
	l := Line{Time: r.now().UTC(), Text: text}
	r.lines[r.next] = l
	r.next = (r.next + 1) % len(r.lines)
	if r.next == 0 {
		r.full = true
	}
	if r.out != nil {
		fmt.Fprintf(r.out, "%s %s\n", l.Time.Local().Format("2006-01-02 15:04:05"), text)
	}
}

// Lines returns the kept lines, oldest first.
func (r *Ring) Lines() []Line {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.full {
		return append([]Line(nil), r.lines[:r.next]...)
	}
	return append(append([]Line(nil), r.lines[r.next:]...), r.lines[:r.next]...)
}
