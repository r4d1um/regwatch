// SPDX-License-Identifier: MIT

package etw

import (
	"context"
	"encoding/binary"
	"time"
)

// Folder events come from Microsoft-Windows-Kernel-File. Like the registry
// events they only say which process created a folder; the folder listings
// stay the source of truth for what changed.
//
// A folder creation is two events: Create (the request, with the file name
// and the create options) and OperationEnd (the result), linked by the IRP
// address. Only the result says whether the folder was new: FILE_CREATED in
// ExtraInformation. The two can arrive in either order (different CPU
// buffers), so the correlator keeps both sides for a while. IRPs are reused
// within milliseconds (on the CI runner one address had 22 results in a
// second), so a result only counts when its time is not before the
// request's: an earlier use's result that arrives late is ignored.

// DirCreated is a folder a process created.
type DirCreated struct {
	Time time.Time // of the Create event
	PID  uint32
	Path string // DOS path when the volume is known, else the kernel path
}

// FileStats is what the file trace session reports when it stops.
type FileStats struct {
	Events      uint64 // Kernel-File events received (all processes)
	DirCreates  uint64 // folder create requests (create or open-if) seen
	Created     uint64 // of those, folders that were new
	EventsLost  uint32
	BuffersLost uint32
}

// FileSource streams created folders until ctx is cancelled.
type FileSource interface {
	Run(ctx context.Context, emit func(DirCreated)) error
}

// Event IDs and keywords of Microsoft-Windows-Kernel-File
// {EDD08927-9CC4-4E65-B970-C2560FB5C289}. The live test checks the keyword
// names against the manifest on the CI runner.
const (
	idFileCreate       = 12
	idFileOperationEnd = 24

	KeywordFileOpEnd  = 0x40
	KeywordFileCreate = 0x80

	// KeywordsFile is what RegWatch enables: create requests and their
	// results. Reads, writes, renames and deletes stay off.
	KeywordsFile = KeywordFileCreate | KeywordFileOpEnd
)

// FileKeywordNames maps the keyword names in the provider manifest to the
// masks above.
var FileKeywordNames = map[string]uint64{
	"KERNEL_FILE_KEYWORD_OP_END": KeywordFileOpEnd,
	"KERNEL_FILE_KEYWORD_CREATE": KeywordFileCreate,
}

// NtCreateFile values, as the Create event carries them: the create
// disposition in the top 8 bits of CreateOptions, the options below.
const (
	fileDirectoryFile = 0x00000001
	fileCreate        = 2 // FILE_CREATE
	fileOpenIf        = 3 // FILE_OPEN_IF
	fileCreated       = 2 // IO_STATUS_BLOCK.Information: FILE_CREATED
)

// FileCreate is the decoded Create event (64-bit layout).
type FileCreate struct {
	Irp, FileObject uint64
	ThreadID        uint32
	CreateOptions   uint32
	Attributes      uint32
	ShareAccess     uint32
	FileName        string
}

// IsDirCreate reports whether the request may create a folder.
func (c FileCreate) IsDirCreate() bool {
	d := c.CreateOptions >> 24
	return c.CreateOptions&fileDirectoryFile != 0 && (d == fileCreate || d == fileOpenIf)
}

// FileOpEnd is the decoded OperationEnd event (64-bit layout).
type FileOpEnd struct {
	Irp, ExtraInformation uint64
	Status                uint32
}

// filePropNames are the Create and OperationEnd fields; the consumer reads
// the bytes directly, the live test reads them through TDH to compare.
var filePropNames = []string{"Irp", "FileObject", "IssuingThreadId", "CreateOptions",
	"CreateAttributes", "ShareAccess", "FileName", "ExtraInformation"}

// parseFileCreate decodes the user data of a Create event: Irp, FileObject
// (pointers), IssuingThreadId, CreateOptions, CreateAttributes, ShareAccess
// (UInt32), FileName (NUL-terminated UTF-16). Reading the bytes directly
// instead of through TDH matters here: the provider reports every file
// open on the system. The live test compares this with TDH.
func parseFileCreate(b []byte) (FileCreate, bool) {
	if len(b) < 32 {
		return FileCreate{}, false
	}
	le := binary.LittleEndian
	return FileCreate{Irp: le.Uint64(b), FileObject: le.Uint64(b[8:]), ThreadID: le.Uint32(b[16:]),
		CreateOptions: le.Uint32(b[20:]), Attributes: le.Uint32(b[24:]), ShareAccess: le.Uint32(b[28:]),
		FileName: utf16z(b[32:])}, true
}

// parseFileOpEnd decodes the user data of an OperationEnd event: Irp,
// ExtraInformation (pointers), Status (NTSTATUS).
func parseFileOpEnd(b []byte) (FileOpEnd, bool) {
	if len(b) < 20 {
		return FileOpEnd{}, false
	}
	le := binary.LittleEndian
	return FileOpEnd{Irp: le.Uint64(b), ExtraInformation: le.Uint64(b[8:]), Status: le.Uint32(b[16:])}, true
}

// correlatorSize is how many open requests and early results are kept per
// generation (two generations each). A request whose result never arrives
// (lost event) is forgotten after two generations.
const correlatorSize = 8192

type pendingCreate struct {
	pid  uint32
	at   time.Time
	name string
}

type earlyEnd struct{ at time.Time }

// dirCorrelator links folder create requests with their results.
type dirCorrelator struct {
	size                int
	pending, oldPending map[uint64]pendingCreate
	ends, oldEnds       map[uint64]earlyEnd
}

func newDirCorrelator(size int) *dirCorrelator {
	return &dirCorrelator{size: size, pending: map[uint64]pendingCreate{}, ends: map[uint64]earlyEnd{}}
}

// create handles a Create event; it returns the folder when its result
// already arrived and said the folder was new.
func (c *dirCorrelator) create(e FileCreate, pid uint32, at time.Time) (DirCreated, bool) {
	if !e.IsDirCreate() || e.Irp == 0 {
		return DirCreated{}, false
	}
	if end, ok := c.ends[e.Irp]; ok && !end.at.Before(at) {
		delete(c.ends, e.Irp)
		return DirCreated{Time: at, PID: pid, Path: e.FileName}, true
	}
	if end, ok := c.oldEnds[e.Irp]; ok && !end.at.Before(at) {
		delete(c.oldEnds, e.Irp)
		return DirCreated{Time: at, PID: pid, Path: e.FileName}, true
	}
	if len(c.pending) >= c.size {
		c.oldPending, c.pending = c.pending, map[uint64]pendingCreate{}
	}
	c.pending[e.Irp] = pendingCreate{pid: pid, at: at, name: e.FileName}
	return DirCreated{}, false
}

// end handles an OperationEnd event.
func (c *dirCorrelator) end(e FileOpEnd, at time.Time) (DirCreated, bool) {
	created := e.Status == 0 && e.ExtraInformation == fileCreated
	p, ok := c.pending[e.Irp]
	if ok && !at.Before(p.at) {
		delete(c.pending, e.Irp)
	} else if p, ok = c.oldPending[e.Irp]; ok && !at.Before(p.at) {
		delete(c.oldPending, e.Irp)
	} else {
		ok = false
	}
	if ok {
		if !created {
			return DirCreated{}, false
		}
		return DirCreated{Time: p.at, PID: p.pid, Path: p.name}, true
	}
	// The result came first (or belongs to a file, not a folder: only the
	// Create event tells). Only new files and folders are kept.
	if created && e.Irp != 0 {
		if len(c.ends) >= c.size {
			c.oldEnds, c.ends = c.ends, map[uint64]earlyEnd{}
		}
		c.ends[e.Irp] = earlyEnd{at: at}
	}
	return DirCreated{}, false
}
