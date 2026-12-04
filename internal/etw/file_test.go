// SPDX-License-Identifier: MIT

package etw

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

func createBytes(irp uint64, opts uint32, name string) []byte {
	b := make([]byte, 32)
	le := binary.LittleEndian
	le.PutUint64(b, irp)
	le.PutUint64(b[8:], 0xffff800012345678)
	le.PutUint32(b[16:], 4242)
	le.PutUint32(b[20:], opts)
	le.PutUint32(b[24:], 0x80)
	le.PutUint32(b[28:], 3)
	for _, u := range utf16.Encode([]rune(name)) {
		b = le.AppendUint16(b, u)
	}
	return le.AppendUint16(b, 0)
}

func endBytes(irp, info uint64, status uint32) []byte {
	b := make([]byte, 20)
	binary.LittleEndian.PutUint64(b, irp)
	binary.LittleEndian.PutUint64(b[8:], info)
	binary.LittleEndian.PutUint32(b[16:], status)
	return b
}

const (
	optMkdir  = fileCreate<<24 | fileDirectoryFile | 0x20 // FILE_SYNCHRONOUS_IO_NONALERT
	optOpenIf = fileOpenIf<<24 | fileDirectoryFile
	optOpen   = 1<<24 | fileDirectoryFile // FILE_OPEN: listing a folder
	optFile   = fileCreate<<24 | 0x40     // FILE_NON_DIRECTORY_FILE
)

func TestParseFile(t *testing.T) {
	c, ok := parseFileCreate(createBytes(0xffffa001, optMkdir, `\Device\HarddiskVolume3\Program Files\Contoso`))
	if !ok || c.Irp != 0xffffa001 || c.ThreadID != 4242 || c.CreateOptions != optMkdir || c.ShareAccess != 3 ||
		c.FileName != `\Device\HarddiskVolume3\Program Files\Contoso` || !c.IsDirCreate() {
		t.Fatalf("parseFileCreate: %+v %v", c, ok)
	}
	if _, ok := parseFileCreate(make([]byte, 31)); ok {
		t.Error("short Create decoded")
	}
	e, ok := parseFileOpEnd(endBytes(0xffffa001, fileCreated, 0))
	if !ok || e.Irp != 0xffffa001 || e.ExtraInformation != fileCreated || e.Status != 0 {
		t.Fatalf("parseFileOpEnd: %+v %v", e, ok)
	}
	if _, ok := parseFileOpEnd(make([]byte, 19)); ok {
		t.Error("short OperationEnd decoded")
	}
	for opts, want := range map[uint32]bool{optMkdir: true, optOpenIf: true, optOpen: false, optFile: false} {
		if got := (FileCreate{CreateOptions: opts}).IsDirCreate(); got != want {
			t.Errorf("IsDirCreate(%#x) = %v", opts, got)
		}
	}
}

func TestDirCorrelator(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	c := newDirCorrelator(4)
	var got []DirCreated
	emit := func(d DirCreated, ok bool) {
		if ok {
			got = append(got, d)
		}
	}
	// Request first, then a successful result.
	emit(c.create(FileCreate{Irp: 1, CreateOptions: optMkdir, FileName: `X:\a`}, 10, t0))
	emit(c.end(FileOpEnd{Irp: 1, ExtraInformation: fileCreated}, t0.Add(time.Millisecond)))
	// Result first (other CPU buffer), later timestamp.
	emit(c.end(FileOpEnd{Irp: 2, ExtraInformation: fileCreated}, t0.Add(time.Millisecond)))
	emit(c.create(FileCreate{Irp: 2, CreateOptions: optOpenIf, FileName: `X:\b`}, 11, t0))
	// A result of an earlier use of the IRP, delivered late, must neither
	// confirm nor end the request; the real result follows.
	emit(c.create(FileCreate{Irp: 7, CreateOptions: optMkdir, FileName: `X:\c`}, 12, t0))
	emit(c.end(FileOpEnd{Irp: 7, Status: 0xC0000035}, t0.Add(-time.Millisecond)))
	emit(c.end(FileOpEnd{Irp: 7, ExtraInformation: fileCreated}, t0.Add(time.Millisecond)))
	// Open-if of an existing folder: FILE_OPENED.
	emit(c.create(FileCreate{Irp: 3, CreateOptions: optOpenIf, FileName: `X:\exists`}, 10, t0))
	emit(c.end(FileOpEnd{Irp: 3, ExtraInformation: 1}, t0))
	// Failed create (already exists).
	emit(c.create(FileCreate{Irp: 4, CreateOptions: optMkdir, FileName: `X:\exists`}, 10, t0))
	emit(c.end(FileOpEnd{Irp: 4, Status: 0xC0000035}, t0))
	// A new file, not a folder: its early result never pairs with a folder.
	emit(c.end(FileOpEnd{Irp: 5, ExtraInformation: fileCreated}, t0))
	emit(c.create(FileCreate{Irp: 5, CreateOptions: optFile, FileName: `X:\file.txt`}, 10, t0))
	// A stale early result of a reused IRP must not confirm a later request.
	emit(c.end(FileOpEnd{Irp: 6, ExtraInformation: fileCreated}, t0))
	emit(c.create(FileCreate{Irp: 6, CreateOptions: optMkdir, FileName: `X:\later`}, 10, t0.Add(time.Second)))
	emit(c.end(FileOpEnd{Irp: 6, Status: 0xC0000035}, t0.Add(time.Second)))

	want := []DirCreated{{t0, 10, `X:\a`}, {t0, 11, `X:\b`}, {t0, 12, `X:\c`}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	if len(c.pending)+len(c.oldPending) != 0 {
		t.Errorf("requests left: %v %v", c.pending, c.oldPending)
	}
}

func TestDirCorrelatorForgets(t *testing.T) {
	t0 := time.Now()
	c := newDirCorrelator(2)
	for i := uint64(1); i <= 5; i++ { // results never arrive
		c.create(FileCreate{Irp: i, CreateOptions: optMkdir, FileName: "x"}, 1, t0)
	}
	if n := len(c.pending) + len(c.oldPending); n > 4 {
		t.Fatalf("%d requests kept, want at most two generations of 2", n)
	}
	if _, ok := c.end(FileOpEnd{Irp: 1, ExtraInformation: fileCreated}, t0); ok {
		t.Error("forgotten request matched")
	}
	if d, ok := c.end(FileOpEnd{Irp: 5, ExtraInformation: fileCreated}, t0); !ok || d.PID != 1 {
		t.Error("recent request not matched")
	}
}
