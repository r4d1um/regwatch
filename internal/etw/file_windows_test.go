// SPDX-License-Identifier: MIT

//go:build windows && (amd64 || arm64)

package etw

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sort"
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
		seq     int
		at      time.Time
	}
	type endSeen struct {
		e   FileOpEnd
		seq int
		at  time.Time
	}
	var (
		mu      sync.Mutex
		creates []seen
		irps    = map[uint64]bool{}
		ends    []endSeen
		tdhEnds []map[string]uint64
		seq     int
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
		seq++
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
			s := seen{raw: raw, tdhName: utf16z(name), tdh: map[string]uint64{}, seq: seq, at: fromFiletime(h.TimeStamp)}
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
			ends = append(ends, endSeen{raw, seq, fromFiletime(h.TimeStamp)})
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
	// Replay our requests and every result of their IRPs (the addresses
	// are reused for other operations right away) through the correlator,
	// in arrival order: exactly one new folder, ours.
	type ev struct {
		seq    int
		create *seen
		end    *endSeen
	}
	var stream []ev
	for i := range creates {
		stream = append(stream, ev{seq: creates[i].seq, create: &creates[i]})
	}
	for i, e := range ends {
		if !irps[e.e.Irp] {
			continue
		}
		te := tdhEnds[i]
		if te["Irp"] != e.e.Irp || te["ExtraInformation"] != e.e.ExtraInformation || te["Status"] != uint64(e.e.Status) {
			t.Errorf("OperationEnd: raw %+v, TDH %v", e.e, te)
		}
		stream = append(stream, ev{seq: e.seq, end: &ends[i]})
	}
	sort.Slice(stream, func(i, j int) bool { return stream[i].seq < stream[j].seq })
	c := newDirCorrelator(correlatorSize)
	var got []DirCreated
	for _, x := range stream {
		var d DirCreated
		var ok bool
		if x.create != nil {
			d, ok = c.create(x.create.raw, self, x.create.at)
		} else {
			d, ok = c.end(x.end.e, x.end.at)
		}
		if ok {
			got = append(got, d)
		}
	}
	t.Logf("%d results of the IRP(s) in the trace; correlator found %v", len(stream)-len(creates), got)
	if len(got) != 1 || got[0].Path != creates[0].raw.FileName {
		t.Errorf("correlator found %v, want exactly %s", got, creates[0].raw.FileName)
	}
	if long := longPath(DOSPath(creates[0].raw.FileName, dosDevices())); !strings.EqualFold(long, dir) &&
		!strings.EqualFold(long, longPath(dir)) {
		t.Errorf("long DOS path %q, want %q", long, longPath(dir))
	}
}
