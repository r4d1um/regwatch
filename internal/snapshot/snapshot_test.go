// SPDX-License-Identifier: MIT

package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeSaver struct {
	fail    map[string]bool
	running atomic.Int32
	peak    atomic.Int32
}

func (f *fakeSaver) Save(_ context.Context, key, file string) error {
	n := f.running.Add(1)
	defer f.running.Add(-1)
	for {
		p := f.peak.Load()
		if n <= p || f.peak.CompareAndSwap(p, n) {
			break
		}
	}
	if f.fail[key] {
		return errors.New("access denied")
	}
	return os.WriteFile(file, []byte("regf "+key), 0o600)
}

func TestTargets(t *testing.T) {
	got := Targets([]string{"S-1-5-21-9-1001", "S-1-5-21-9-1001_Classes", "S-1-5-21-9-1000"})
	var files []string
	for _, x := range got {
		files = append(files, x.File)
	}
	want := "SOFTWARE.hiv SYSTEM.hiv S-1-5-21-9-1000.hiv S-1-5-21-9-1000_Classes.hiv S-1-5-21-9-1001.hiv S-1-5-21-9-1001_Classes.hiv"
	if strings.Join(files, " ") != want {
		t.Fatal(files)
	}
}

func TestTakeSavesAllAndRenames(t *testing.T) {
	dir := t.TempDir()
	f := &fakeSaver{}
	s, err := Take(context.Background(), f, dir, Targets([]string{"S-1", "S-2", "S-3"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Files) != 8 {
		t.Fatalf("files: %v", s.Files)
	}
	if p := f.peak.Load(); p > Parallel {
		t.Fatalf("ran %d saves at once", p)
	}
	tmp, _ := filepath.Glob(filepath.Join(dir, "*.tmp"))
	if len(tmp) != 0 {
		t.Fatalf("temp files left: %v", tmp)
	}
	if err := s.Remove(); err != nil {
		t.Fatal(err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(left) != 0 {
		t.Fatalf("not removed: %v", left)
	}
}

func TestOptionalFailureIsWarningRequiredIsError(t *testing.T) {
	f := &fakeSaver{fail: map[string]bool{`HKU\S-1`: true}}
	s, err := Take(context.Background(), f, t.TempDir(), Targets([]string{"S-1"}))
	if err != nil || len(s.Warnings) != 1 || len(s.Files) != 3 {
		t.Fatalf("err=%v warnings=%v files=%v", err, s.Warnings, s.Files)
	}
	f = &fakeSaver{fail: map[string]bool{`HKLM\SYSTEM`: true}}
	if _, err := Take(context.Background(), f, t.TempDir(), Targets(nil)); err == nil || !strings.Contains(err.Error(), `HKLM\SYSTEM`) {
		t.Fatalf("want error for SYSTEM, got %v", err)
	}
}
