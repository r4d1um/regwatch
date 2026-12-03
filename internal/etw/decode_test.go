// SPDX-License-Identifier: MIT

package etw

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

func wstr(s string, nul bool) []byte {
	u := utf16.Encode([]rune(s))
	if nul {
		u = append(u, 0)
	}
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}

func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func TestUTF16z(t *testing.T) {
	cases := map[string][]byte{
		"":                     nil,
		"a":                    {'a', 0},
		`C:\Programme\Größe`:   wstr(`C:\Programme\Größe`, true),
		"no-nul":               wstr("no-nul", false),
		"cut":                  append(wstr("cut", true), wstr("after", true)...),
		"emoji \U0001F600 end": wstr("emoji \U0001F600 end", true),
	}
	for want, in := range cases {
		if got := utf16z(in); got != want {
			t.Errorf("utf16z(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFromFiletime(t *testing.T) {
	// 2026-05-04 09:00:00 UTC
	want := time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	ft := want.UnixNano()/100 + filetimeEpochDiff
	if got := fromFiletime(ft); !got.Equal(want) {
		t.Errorf("fromFiletime = %v, want %v", got, want)
	}
	if !fromFiletime(0).IsZero() || !fromFiletime(-5).IsZero() {
		t.Error("zero/negative FILETIME must give the zero time")
	}
}

func TestDOSPath(t *testing.T) {
	dev := map[string]string{
		`\Device\HarddiskVolume3`:  "C:",
		`\Device\HarddiskVolume31`: "D:",
		`\SystemRoot`:              `C:\Windows`,
	}
	cases := []struct{ in, want string }{
		{`\Device\HarddiskVolume3\Windows\System32\msiexec.exe`, `C:\Windows\System32\msiexec.exe`},
		{`\device\harddiskvolume3\x.exe`, `C:\x.exe`},
		{`\Device\HarddiskVolume31\Setup\setup.exe`, `D:\Setup\setup.exe`},
		{`\Device\HarddiskVolume3`, `C:`},
		{`\Device\HarddiskVolume39\a.exe`, `\Device\HarddiskVolume39\a.exe`}, // unknown: unchanged
		{`\SystemRoot\System32\smss.exe`, `C:\Windows\System32\smss.exe`},
		{`\??\C:\Users\ops\Downloads\WidgetSetup.exe`, `C:\Users\ops\Downloads\WidgetSetup.exe`},
		{`\\?\C:\Tools\a.exe`, `C:\Tools\a.exe`},
		{`\??\UNC\lab-pi\share\setup.exe`, `\\lab-pi\share\setup.exe`},
		{`C:\already\dos.exe`, `C:\already\dos.exe`},
		{``, ``},
	}
	for _, c := range cases {
		if got := DOSPath(c.in, dev); got != c.want {
			t.Errorf("DOSPath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCommandLineFrom(t *testing.T) {
	const base = uintptr(0x10000)
	text := wstr(`"C:\Users\ops\Downloads\WidgetSetup.exe" /S`, false)
	buf := make([]byte, 16, 16+len(text))
	binary.LittleEndian.PutUint16(buf[0:], uint16(len(text)))
	binary.LittleEndian.PutUint16(buf[2:], uint16(len(text)))
	binary.LittleEndian.PutUint64(buf[8:], uint64(base+16))
	buf = append(buf, text...)

	got, ok := commandLineFrom(buf, base)
	if !ok || got != `"C:\Users\ops\Downloads\WidgetSetup.exe" /S` {
		t.Fatalf("commandLineFrom = %q, %v", got, ok)
	}

	empty := make([]byte, 16)
	if got, ok := commandLineFrom(empty, base); !ok || got != "" {
		t.Errorf("empty: %q, %v", got, ok)
	}

	bad := append([]byte(nil), buf...)
	binary.LittleEndian.PutUint64(bad[8:], uint64(base+uintptr(len(buf)))) // points past the end
	if _, ok := commandLineFrom(bad, base); ok {
		t.Error("pointer past the buffer must fail")
	}
	binary.LittleEndian.PutUint64(bad[8:], uint64(base-8)) // before the buffer
	if _, ok := commandLineFrom(bad, base); ok {
		t.Error("pointer before the buffer must fail")
	}
	binary.LittleEndian.PutUint16(bad[0:], 0xFFFE) // length larger than the buffer
	binary.LittleEndian.PutUint64(bad[8:], uint64(base+16))
	if _, ok := commandLineFrom(bad, base); ok {
		t.Error("oversized length must fail")
	}
	if _, ok := commandLineFrom(buf[:10], base); ok {
		t.Error("short header must fail")
	}
}

func TestDecode(t *testing.T) {
	at := time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	start := map[string][]byte{
		"ProcessID":       le32(4120),
		"ParentProcessID": le32(3312),
		"ImageName":       wstr(`\Device\HarddiskVolume3\Users\ops\Downloads\WidgetSetup.exe`, true),
	}
	get := func(m map[string][]byte) props {
		return func(n string) ([]byte, bool) { b, ok := m[n]; return b, ok }
	}
	e, ok := decode(idProcessStart, at, get(start))
	if !ok || e.Kind != ProcessStart || e.PID != 4120 || e.PPID != 3312 || !e.Time.Equal(at) ||
		e.Image != `\Device\HarddiskVolume3\Users\ops\Downloads\WidgetSetup.exe` {
		t.Fatalf("start: %+v %v", e, ok)
	}

	stop := map[string][]byte{"ProcessID": le32(4120), "ImageName": []byte("WidgetSetup.exe\x00")}
	e, ok = decode(idProcessStop, at, get(stop))
	if !ok || e.Kind != ProcessStop || e.PID != 4120 || e.Image != "WidgetSetup.exe" {
		t.Fatalf("stop: %+v %v", e, ok)
	}

	if _, ok := decode(5, at, get(start)); ok {
		t.Error("unknown event id must be skipped")
	}
	if _, ok := decode(idProcessStart, at, get(map[string][]byte{"ProcessID": {1, 2}})); ok {
		t.Error("short ProcessID must be skipped")
	}
	if _, ok := decode(idProcessStart, at, get(nil)); ok {
		t.Error("missing ProcessID must be skipped")
	}
}
