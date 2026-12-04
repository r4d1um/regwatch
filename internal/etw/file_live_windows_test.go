// SPDX-License-Identifier: MIT

//go:build windows && (amd64 || arm64)

package etw_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/filelog"
)

// TestLiveFolderEvents runs the real Kernel-File consumer through filelog,
// creates folders directly and through a child cmd.exe (watched only after
// it exited, so its folder comes from the replay ring) and checks that the
// log names them with their long paths. Needs administrator rights.
func TestLiveFolderEvents(t *testing.T) {
	root := t.TempDir() // a short 8.3 name on GitHub's runners (RUNNER~1)
	var stats etw.FileStats
	started := time.Now()
	l, err := filelog.Start(func(ready func(), stopped func(etw.FileStats)) etw.FileSource {
		return etw.KernelFile{SessionName: "RegWatch Test Folders", Ready: ready,
			Stopped: func(s etw.FileStats) { stats = s; stopped(s) }}
	}, 30*time.Second)
	if errors.Is(err, etw.ErrAccessDenied) {
		t.Skip("needs administrator rights")
	}
	if err != nil {
		t.Fatal(err)
	}
	self := uint32(os.Getpid())
	l.Watch(self, started.Add(-time.Second))

	direct := filepath.Join(root, "Direct", "Nested")
	if err := os.MkdirAll(direct, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(direct, 0o755); err != nil { // exists: no new event
		t.Fatal(err)
	}
	cmd := exec.Command("cmd.exe", "/c", "mkdir", filepath.Join(root, "FromChild"))
	childStart := time.Now()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mkdir: %v\n%s", err, out)
	}
	time.Sleep(500 * time.Millisecond)
	child := uint32(cmd.ProcessState.Pid())
	l.Watch(child, childStart.Add(-time.Second))
	l.Unwatch(child, time.Now())
	time.Sleep(500 * time.Millisecond)

	res, err := l.Finish()
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	t.Logf("stats: %+v, collector %+v, %.0f events/s over %s", stats, res.Stats,
		float64(stats.Events)/elapsed.Seconds(), elapsed.Round(time.Millisecond))

	long := func(p string) string {
		if ev, err := filepath.EvalSymlinks(p); err == nil {
			return ev
		}
		return p
	}
	got := map[string][]uint32{}
	for _, d := range res.Creates {
		if strings.Contains(strings.ToUpper(d.Path), `\DIRECT`) || strings.Contains(strings.ToUpper(d.Path), `\FROMCHILD`) {
			t.Logf("folder: pid %d %s", d.PID, d.Path)
			got[strings.ToUpper(d.Path)] = append(got[strings.ToUpper(d.Path)], d.PID)
		}
	}
	for path, pid := range map[string]uint32{
		filepath.Join(root, "Direct"):    self,
		direct:                           self,
		filepath.Join(root, "FromChild"): child,
	} {
		p := strings.ToUpper(long(path))
		if pids := got[p]; len(pids) != 1 || pids[0] != pid {
			t.Errorf("%s: pids %v, want exactly [%d] (logged paths: %v)", long(path), pids, pid, keys(got))
		}
	}
}

func keys(m map[string][]uint32) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
