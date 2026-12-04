// SPDX-License-Identifier: MIT

package folders

import "syscall"

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	procSetThreadPriority = kernel32.NewProc("SetThreadPriority")
)

const (
	threadModeBackgroundBegin = 0x00010000
	threadModeBackgroundEnd   = 0x00020000
	currentThread             = ^uintptr(1) // GetCurrentThread() pseudo handle (-2)
)

// backgroundIO puts the calling OS thread into background processing mode
// (very low I/O and memory priority) until restore is called. The caller
// must hold the thread with runtime.LockOSThread. Failures are ignored: the
// listing then just runs at normal priority.
func backgroundIO() (restore func()) {
	r, _, _ := procSetThreadPriority.Call(currentThread, threadModeBackgroundBegin)
	if r == 0 {
		return func() {}
	}
	return func() { procSetThreadPriority.Call(currentThread, threadModeBackgroundEnd) }
}
