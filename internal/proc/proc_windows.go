// SPDX-License-Identifier: MIT

//go:build windows

package proc

import (
	"fmt"
	"sync"
	"syscall"
)

var (
	ntdll            = syscall.NewLazyDLL("ntdll.dll")
	ntSuspendProcess = ntdll.NewProc("NtSuspendProcess")
	ntResumeProcess  = ntdll.NewProc("NtResumeProcess")
)

const processSuspendResume = 0x0800

// Suspend freezes every thread of the process. Suspensions nest, so it does
// not interfere with a debugger or another tool that also suspended it.
func Suspend(pid uint32) (ResumeFunc, error) {
	h, err := syscall.OpenProcess(processSuspendResume, false, pid)
	if err != nil {
		return nil, fmt.Errorf("open process %d: %w", pid, err)
	}
	if st, _, _ := ntSuspendProcess.Call(uintptr(h)); st != 0 {
		syscall.CloseHandle(h)
		return nil, fmt.Errorf("suspend process %d: NTSTATUS 0x%08x", pid, st)
	}
	var once sync.Once
	var rerr error
	return func() error {
		once.Do(func() {
			if st, _, _ := ntResumeProcess.Call(uintptr(h)); st != 0 {
				rerr = fmt.Errorf("resume process %d: NTSTATUS 0x%08x", pid, st)
			}
			syscall.CloseHandle(h)
		})
		return rerr
	}, nil
}
