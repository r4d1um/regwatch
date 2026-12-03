// SPDX-License-Identifier: MIT

package etw

import (
	"encoding/binary"
	"strings"
	"time"
	"unicode/utf16"
)

// Decoding helpers for the Windows consumer. They work on plain bytes so
// they are tested on every platform.

// utf16z decodes a little-endian UTF-16 string up to the first NUL (or the
// end of b; an odd trailing byte is ignored).
func utf16z(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// u32 reads a little-endian uint32; short input gives 0 and false.
func u32(b []byte) (uint32, bool) {
	if len(b) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}

// filetimeEpochDiff is the number of 100 ns intervals between 1601-01-01 and
// 1970-01-01.
const filetimeEpochDiff = 116444736000000000

// fromFiletime converts a FILETIME (100 ns since 1601, UTC) to time.Time.
// Zero or negative values give the zero time.
func fromFiletime(ft int64) time.Time {
	if ft <= 0 {
		return time.Time{}
	}
	return time.Unix(0, (ft-filetimeEpochDiff)*100).UTC()
}

// DOSPath turns a kernel path (\Device\HarddiskVolume3\Windows\notepad.exe)
// into a DOS path (C:\Windows\notepad.exe). devices maps kernel prefixes to
// their DOS form, e.g. `\Device\HarddiskVolume3` -> `C:` (from
// QueryDosDevice) and `\SystemRoot` -> `C:\Windows`. `\??\` and `\\?\`
// prefixes are stripped. A path that matches nothing is returned unchanged,
// so the rules (which usually match the file name) still work.
func DOSPath(nt string, devices map[string]string) string {
	for _, p := range []string{`\??\UNC\`, `\\?\UNC\`} {
		if hasPrefixFold(nt, p) {
			return `\\` + nt[len(p):]
		}
	}
	for _, p := range []string{`\??\`, `\\?\`} {
		if hasPrefixFold(nt, p) {
			return nt[len(p):]
		}
	}
	best := ""
	for dev := range devices {
		if len(dev) > len(best) && hasPrefixFold(nt, dev) && (len(nt) == len(dev) || nt[len(dev)] == '\\') {
			best = dev
		}
	}
	if best == "" {
		return nt
	}
	return devices[best] + nt[len(best):]
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// commandLineFrom decodes the buffer NtQueryInformationProcess returns for
// ProcessCommandLineInformation: a UNICODE_STRING (Length, MaximumLength,
// 64-bit Buffer pointer) followed by the characters it points to. base is the
// address of buf[0]; the pointer must land inside buf.
func commandLineFrom(buf []byte, base uintptr) (string, bool) {
	const hdr = 16 // USHORT, USHORT, 4 bytes padding, PWSTR (64-bit)
	if len(buf) < hdr {
		return "", false
	}
	n := int(binary.LittleEndian.Uint16(buf))
	ptr := uintptr(binary.LittleEndian.Uint64(buf[8:]))
	if n == 0 {
		return "", true
	}
	if ptr < base {
		return "", false
	}
	off := ptr - base
	if off > uintptr(len(buf)) || uintptr(len(buf))-off < uintptr(n) {
		return "", false
	}
	return utf16z(buf[off : off+uintptr(n)]), true
}

// Event IDs and keyword of Microsoft-Windows-Kernel-Process.
const (
	idProcessStart = 1
	idProcessStop  = 2
	keywordProcess = 0x10 // WINEVENT_KEYWORD_PROCESS
)

// props gives the raw bytes of a named event property (TdhGetProperty on
// Windows, a map in tests).
type props func(name string) ([]byte, bool)

// decode builds an Event from a Kernel-Process event. Unknown event IDs and
// events without a process ID give ok=false.
func decode(id uint16, at time.Time, get props) (Event, bool) {
	var e Event
	switch id {
	case idProcessStart:
		e.Kind = ProcessStart
	case idProcessStop:
		e.Kind = ProcessStop
	default:
		return e, false
	}
	b, _ := get("ProcessID")
	pid, ok := u32(b)
	if !ok {
		return e, false
	}
	e.PID, e.Time = pid, at
	if b, ok := get("ParentProcessID"); ok {
		e.PPID, _ = u32(b)
	}
	if b, ok := get("ImageName"); ok {
		if e.Kind == ProcessStop {
			// The stop event carries the image name as an ANSI string.
			e.Image = strings.TrimRight(string(b), "\x00")
		} else {
			e.Image = utf16z(b)
		}
	}
	return e, true
}
