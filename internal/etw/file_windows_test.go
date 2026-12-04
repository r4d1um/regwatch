// SPDX-License-Identifier: MIT

//go:build windows && (amd64 || arm64)

package etw

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFileKeywords(t *testing.T) {
	kws, err := providerKeywords(kernelFileGUID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, k := range kws {
		t.Logf("keyword %#06x %s", k.Value, k.Name)
		got[k.Name] = k.Value
	}
	for name, want := range FileKeywordNames {
		if v, ok := got[name]; !ok || v != want {
			t.Errorf("keyword %s = %#x (present %v), want %#x", name, v, ok, want)
		}
	}
}

// TestFileRawMatchesTDH creates a folder, reads its Create and
// OperationEnd events both from the raw bytes (as the consumer does) and
// through TDH, and checks that they agree. Needs administrator rights.
func TestFileRawMatchesTDH(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "RegWatchRawCheck")
	marker := strings.ToUpper(filepath.Base(dir))
	self := uint32(os.Getpid())

	type seen struct {
		raw     FileCreate
		tdh     map[string]uint64
		tdhName string
	}
	var (
		mu      sync.Mutex
		creates []seen
		irps    = map[uint64]bool{}
		ends    []FileOpEnd
		tdhEnds []map[string]uint64
	)
	num := func(rec *eventRecord, name string) uint64 {
		b, ok := property(rec, name)
		if !ok {
			t.Errorf("TDH: no %s in event %d", name, rec.EventHeader.EventDescriptor.ID)
			return 0
		}
		if len(b) == 4 {
			return uint64(binary.LittleEndian.Uint32(b))
		}
		return ptr(b)
	}
	handle := func(rec *eventRecord) {
		h := &rec.EventHeader
		if h.ProviderID != kernelFileGUID {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch h.EventDescriptor.ID {
		case idFileCreate:
			if h.ProcessID != self {
				return
			}
			raw, ok := parseFileCreate(userData(rec))
			if !ok || !strings.Contains(strings.ToUpper(raw.FileName), marker) {
				return
			}
			name, _ := property(rec, "FileName")
			s := seen{raw: raw, tdhName: utf16z(name), tdh: map[string]uint64{}}
			for _, n := range []string{"Irp", "FileObject", "IssuingThreadId", "CreateOptions", "CreateAttributes", "ShareAccess"} {
				s.tdh[n] = num(rec, n)
			}
			t.Logf("Create v%d: %+v", h.EventDescriptor.Version, raw)
			creates = append(creates, s)
			irps[raw.Irp] = true
		case idFileOperationEnd:
			raw, ok := parseFileOpEnd(userData(rec))
			if !ok {
				return
			}
			ends = append(ends, raw)
			tdhEnds = append(tdhEnds, map[string]uint64{"Irp": num(rec, "Irp"),
				"ExtraInformation": num(rec, "ExtraInformation"), "Status": num(rec, "Status")})
			if len(ends) > 200000 { // keep memory bounded on a busy machine
				ends, tdhEnds = ends[100000:], tdhEnds[100000:]
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := runTrace(ctx, "RegWatch Test File Raw", provider{kernelFileGUID, traceLevelVerbose, KeywordsFile, true},
			func() { close(ready) }, handle)
		done <- err
	}()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		if errors.Is(err, ErrAccessDenied) {
			t.Skip("needs administrator rights")
		}
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(creates) == 0 {
		t.Fatalf("saw no Create event for %s", dir)
	}
	for _, s := range creates {
		r := s.raw
		for n, v := range map[string]uint64{"Irp": r.Irp, "FileObject": r.FileObject, "IssuingThreadId": uint64(r.ThreadID),
			"CreateOptions": uint64(r.CreateOptions), "CreateAttributes": uint64(r.Attributes), "ShareAccess": uint64(r.ShareAccess)} {
			if s.tdh[n] != v {
				t.Errorf("Create %s: raw %#x, TDH %#x", n, v, s.tdh[n])
			}
		}
		if s.tdhName != r.FileName {
			t.Errorf("Create FileName: raw %q, TDH %q", r.FileName, s.tdhName)
		}
		if !r.IsDirCreate() {
			t.Errorf("Mkdir not seen as a folder create: options %#x", r.CreateOptions)
		}
	}
	var results []FileOpEnd
	for i, e := range ends {
		if !irps[e.Irp] {
			continue
		}
		te := tdhEnds[i]
		if te["Irp"] != e.Irp || te["ExtraInformation"] != e.ExtraInformation || te["Status"] != uint64(e.Status) {
			t.Errorf("OperationEnd: raw %+v, TDH %v", e, te)
		}
		t.Logf("OperationEnd: %+v", e)
		results = append(results, e)
	}
	created := 0
	for _, e := range results {
		if e.Status == 0 && e.ExtraInformation == fileCreated {
			created++
		}
	}
	if long := longPath(DOSPath(creates[0].raw.FileName, dosDevices())); !strings.EqualFold(long, dir) &&
		!strings.EqualFold(long, longPath(dir)) {
		t.Errorf("long DOS path %q, want %q", long, longPath(dir))
	}
	if created != 1 {
		t.Errorf("%d results said FILE_CREATED, want 1 (of %d results)", created, len(results))
	}
}
