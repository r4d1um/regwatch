// SPDX-License-Identifier: MIT

//go:build windows && (amd64 || arm64)

package etw

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// Sizes and offsets of the 64-bit structures as in the Windows SDK headers.
func TestLayout(t *testing.T) {
	var lf eventTraceLogfile
	var rec eventRecord
	checks := []struct {
		name      string
		got, want uintptr
	}{
		{"sizeof(EVENT_TRACE_PROPERTIES)", unsafe.Sizeof(eventTraceProperties{}), 120},
		{"sizeof(EVENT_TRACE_HEADER)", unsafe.Sizeof(eventTraceHeader{}), 48},
		{"sizeof(EVENT_TRACE)", unsafe.Sizeof(eventTrace{}), 88},
		{"sizeof(TRACE_LOGFILE_HEADER)", unsafe.Sizeof(traceLogfileHeader{}), 280},
		{"sizeof(EVENT_TRACE_LOGFILEW)", unsafe.Sizeof(lf), 448},
		{"EVENT_TRACE_LOGFILEW.LogfileHeader", unsafe.Offsetof(lf.LogfileHeader), 120},
		{"EVENT_TRACE_LOGFILEW.EventRecordCallback", unsafe.Offsetof(lf.EventRecordCallback), 424},
		{"EVENT_TRACE_LOGFILEW.Context", unsafe.Offsetof(lf.Context), 440},
		{"sizeof(EVENT_HEADER)", unsafe.Sizeof(eventHeader{}), 80},
		{"sizeof(EVENT_RECORD)", unsafe.Sizeof(rec), 112},
		{"EVENT_RECORD.UserContext", unsafe.Offsetof(rec.UserContext), 104},
		{"sizeof(PROPERTY_DATA_DESCRIPTOR)", unsafe.Sizeof(propertyDataDescriptor{}), 16},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

// TestLiveProcessEvents starts the real consumer and a child process with a
// known command line. Needs administrator rights (GitHub's Windows runners
// have them); skipped otherwise.
func TestLiveProcessEvents(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var mu sync.Mutex
	var events []Event
	ready := make(chan struct{})
	errc := make(chan error, 1)
	k := KernelProcess{SessionName: "RegWatch Test Session", Ready: func() { close(ready) }}
	go func() {
		errc <- k.Run(ctx, func(e Event) {
			mu.Lock()
			events = append(events, e)
			mu.Unlock()
		})
	}()
	select {
	case <-ready:
	case err := <-errc:
		if errors.Is(err, ErrAccessDenied) {
			t.Skip("needs administrator rights")
		}
		t.Fatalf("Run: %v", err)
	case <-ctx.Done():
		t.Fatal("consumer did not get ready")
	}

	// ping waits about two seconds, long enough to read its command line.
	cmd := exec.Command("ping.exe", "-n", "3", "127.0.0.1")
	if err := cmd.Run(); err != nil {
		t.Fatalf("ping: %v", err)
	}
	pid := uint32(cmd.ProcessState.Pid())

	var start, stop *Event
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && (start == nil || stop == nil) {
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		for i := range events {
			e := events[i]
			if e.PID != pid {
				continue
			}
			switch e.Kind {
			case ProcessStart:
				start = &e
			case ProcessStop:
				stop = &e
			}
		}
		mu.Unlock()
	}
	cancel()
	if err := <-errc; err != nil {
		t.Errorf("Run returned %v after cancel", err)
	}

	if start == nil {
		t.Fatalf("no start event for pid %d (%d events seen)", pid, len(events))
	}
	t.Logf("start: %+v", *start)
	if !strings.EqualFold(start.Image[max(0, len(start.Image)-8):], "ping.exe") || !strings.Contains(start.Image, `:\`) {
		t.Errorf("image = %q, want a DOS path ending in ping.exe", start.Image)
	}
	if !strings.Contains(start.CommandLine, "127.0.0.1") {
		t.Errorf("command line = %q, want it to contain 127.0.0.1", start.CommandLine)
	}
	if start.PPID == 0 {
		t.Error("parent pid is 0")
	}
	if d := time.Since(start.Time); d < 0 || d > time.Minute {
		t.Errorf("start time %v is off", start.Time)
	}
	if stop == nil {
		t.Errorf("no stop event for pid %d", pid)
	}
}

// TestRegistryKeywords checks the keyword masks against the provider
// manifest installed on this machine.
func TestRegistryKeywords(t *testing.T) {
	kws, err := providerKeywords(kernelRegistryGUID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, k := range kws {
		t.Logf("keyword %#06x %s", k.Value, k.Name)
		got[k.Name] = k.Value
	}
	for name, want := range RegistryKeywordNames {
		if v, ok := got[name]; !ok || v != want {
			t.Errorf("keyword %s = %#x (present %v), want %#x", name, v, ok, want)
		}
	}
}
