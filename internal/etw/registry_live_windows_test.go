// SPDX-License-Identifier: MIT

//go:build windows && (amd64 || arm64)

package etw_test

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/reglog"
)

var (
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKey  = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValue   = advapi32.NewProc("RegSetValueExW")
	procRegDeleteVal  = advapi32.NewProc("RegDeleteValueW")
	procRegDeleteKey  = advapi32.NewProc("RegDeleteKeyW")
	procRegDeleteTree = advapi32.NewProc("RegDeleteTreeW")
)

const (
	hkeyCurrentUser = 0x80000001
	keyAllAccess    = 0xF003F
	regSZ           = 1
	testKey         = `Software\RegWatchETWTest`
)

func u16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func check(t *testing.T, what string, r uintptr) {
	t.Helper()
	if r != 0 {
		t.Fatalf("%s: %v", what, syscall.Errno(r))
	}
}

func setString(t *testing.T, k syscall.Handle, name, data string) {
	d, _ := syscall.UTF16FromString(data)
	check(t, "RegSetValueEx "+name, func() uintptr {
		r, _, _ := procRegSetValue.Call(uintptr(k), uintptr(unsafe.Pointer(u16(name))), 0, regSZ,
			uintptr(unsafe.Pointer(&d[0])), uintptr(len(d)*2))
		return r
	}())
}

// TestLiveRegistryEvents runs the real registry consumer through
// reglog, writes known keys directly and through a child reg.exe, and
// checks that the log names them. Needs administrator rights (GitHub's
// Windows runners have them); skipped otherwise.
func TestLiveRegistryEvents(t *testing.T) {
	procRegDeleteTree.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(u16(testKey))))
	defer procRegDeleteTree.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(u16(testKey))))

	var stats etw.RegistryStats
	started := time.Now()
	l, err := reglog.Start(func(ready func(), stopped func(etw.RegistryStats)) etw.RegistrySource {
		return etw.KernelRegistry{SessionName: "RegWatch Test Registry", Ready: ready,
			Stopped: func(s etw.RegistryStats) { stats = s; stopped(s) }}
	}, 30*time.Second)
	if errors.Is(err, etw.ErrAccessDenied) {
		t.Skip("needs administrator rights")
	}
	if err != nil {
		t.Fatal(err)
	}
	self := uint32(os.Getpid())
	l.Watch(self, started.Add(-time.Second))

	var k syscall.Handle
	var disp uint32
	r, _, _ := procRegCreateKey.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(u16(testKey+`\Sub`))), 0, 0, 0,
		keyAllAccess, 0, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&disp)))
	check(t, "RegCreateKeyEx", r)
	setString(t, k, "Answer", "42")
	setString(t, k, "Gone", "x")
	r, _, _ = procRegDeleteVal.Call(uintptr(k), uintptr(unsafe.Pointer(u16("Gone"))))
	check(t, "RegDeleteValue", r)
	syscall.RegCloseKey(k)

	// reg.exe is watched only after it exited: its events come from the
	// replay ring, like a child whose start event arrives late.
	cmd := exec.Command("reg.exe", "add", `HKCU\`+testKey, "/v", "FromReg", "/d", "hello", "/f")
	regStart := time.Now()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("reg add: %v\n%s", err, out)
	}
	time.Sleep(500 * time.Millisecond) // let the 100 ms flush timer deliver
	l.Watch(uint32(cmd.ProcessState.Pid()), regStart.Add(-time.Second))
	l.Unwatch(uint32(cmd.ProcessState.Pid()), time.Now())

	r, _, _ = procRegDeleteKey.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(u16(testKey+`\Sub`))))
	check(t, "RegDeleteKey", r)
	time.Sleep(500 * time.Millisecond)

	res, err := l.Finish()
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	t.Logf("stats: %+v, collector %+v, %.0f events/s over %s", stats, res.Stats,
		float64(res.Stats.Events)/elapsed.Seconds(), elapsed.Round(time.Millisecond))

	type want struct {
		pid   uint32
		op    etw.RegOp
		key   string // trailing part
		value string
	}
	wants := []want{
		{self, etw.RegCreateKey, testKey + `\Sub`, ""},
		{self, etw.RegSetValue, testKey + `\Sub`, "Answer"},
		{self, etw.RegDeleteValue, testKey + `\Sub`, "Gone"},
		{uint32(cmd.ProcessState.Pid()), etw.RegSetValue, testKey, "FromReg"},
		{self, etw.RegDeleteKey, testKey + `\Sub`, ""},
	}
	for _, w := range res.Writes {
		if strings.Contains(strings.ToUpper(w.Key), "REGWATCHETWTEST") {
			t.Logf("write: pid %d %s %q partial=%v value %q", w.PID, w.Op, w.Key, w.Partial, w.Value)
		}
	}
	for _, w := range wants {
		found := false
		for _, g := range res.Writes {
			key := strings.ToUpper(g.Key)
			if g.PID == w.pid && g.Op == w.op && strings.EqualFold(g.Value, w.value) &&
				(key == strings.ToUpper(w.key) || strings.HasSuffix(key, strings.ToUpper(`\`+w.key))) {
				found = true
				if g.Partial || !strings.HasPrefix(g.Key, `HKU\S-1-5-`) {
					t.Logf("note: %s %s resolved only to %q (partial=%v)", w.op, w.value, g.Key, g.Partial)
				}
			}
		}
		if !found {
			t.Errorf("no %s %s\\%s by pid %d in the log", w.op, w.key, w.value, w.pid)
		}
	}
}
