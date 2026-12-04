// SPDX-License-Identifier: MIT

package pidwin

import (
	"reflect"
	"testing"
	"time"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func at(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }

func TestReplayOnce(t *testing.T) {
	s := New[string](4)
	s.Hold("early", 7, at(-1000)) // before the window
	s.Hold("a", 7, at(10))
	s.Hold("other", 8, at(11))
	s.Hold("b", 7, at(12))
	var got []string
	if !s.Watch(7, at(0), func(e string) { got = append(got, e) }) {
		t.Fatal("Watch: false")
	}
	if !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("replayed %v", got)
	}
	if s.Watch(7, at(0), func(e string) { t.Errorf("replayed %q twice", e) }) {
		t.Error("second Watch of an open window: true")
	}
	if !s.Unwatch(7, at(20)) || s.Unwatch(7, at(30)) {
		t.Error("Unwatch: want true once")
	}
	// A new window (PID reused) must not replay the processed events.
	s.Watch(7, at(0), func(e string) { t.Errorf("replayed %q again", e) })
}

func TestRingOverwritesOldest(t *testing.T) {
	s := New[int](2)
	for i := 1; i <= 3; i++ {
		s.Hold(i, 5, at(i))
	}
	var got []int
	s.Watch(5, at(0), func(e int) { got = append(got, e) })
	if !reflect.DeepEqual(got, []int{2, 3}) {
		t.Fatalf("replayed %v, want [2 3]", got)
	}
}

func TestWindows(t *testing.T) {
	s := New[int](0)
	s.Hold(1, 5, at(1)) // no ring: dropped
	s.Watch(5, at(100), func(int) { t.Error("replay without a ring") })
	s.Unwatch(5, at(200))
	for _, c := range []struct {
		ms   int
		want bool
	}{{100 - 40, true}, {100 - 60, false}, {150, true}, {240, true}, {260, false}} {
		if got := s.Watched(5, at(c.ms)); got != c.want {
			t.Errorf("Watched(%d ms) = %v, want %v", c.ms, got, c.want)
		}
	}
	if s.Watched(6, at(150)) {
		t.Error("unknown pid watched")
	}
}
