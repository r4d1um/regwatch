// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// The Service Control Manager protocol, called through syscall (stdlib only):
// StartServiceCtrlDispatcherW connects the process to the SCM and calls
// serviceMain on a new thread; serviceMain registers the control handler,
// reports the state changes and returns when the service has stopped.

var (
	advapi32                          = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispatcherW   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = advapi32.NewProc("SetServiceStatus")
)

const (
	serviceWin32OwnProcess = 0x10

	serviceStopped      = 1
	serviceStartPending = 2
	serviceStopPending  = 3
	serviceRunning      = 4

	serviceAcceptStop     = 0x1
	serviceAcceptShutdown = 0x4

	serviceControlStop        = 1
	serviceControlInterrogate = 4
	serviceControlShutdown    = 5

	errorCallNotImplemented                    = 120
	errorServiceSpecificError                  = 1066
	errorFailedServiceControllerConnect        = 1063
	startWaitHint                              = 60 * time.Second
	stopWaitHint                               = 3 * time.Minute // the second snapshot of a running session
	stopCheckpointEvery                        = 5 * time.Second
	exitCodeServiceFailed               uint32 = 1
)

type serviceTableEntry struct {
	name *uint16
	proc uintptr
}

// serviceStatus is SERVICE_STATUS.
type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

// svc is the one service this process runs. Callbacks from the SCM come in
// on its threads, so everything they touch is here, behind mu.
var svc struct {
	mu      sync.Mutex
	name    *uint16
	handle  uintptr
	status  serviceStatus
	run     func(ctx context.Context, ready func()) error
	cancel  context.CancelFunc
	stopped chan struct{}
	err     error
}

// setState reports a state to the SCM. Pending states get a wait hint and
// an increasing checkpoint.
func setState(state uint32, wait time.Duration, exitErr error) {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	setStateLocked(state, wait, exitErr)
}

func setStateLocked(state uint32, wait time.Duration, exitErr error) {
	s := &svc.status
	s.ServiceType = serviceWin32OwnProcess
	if state == s.CurrentState && (state == serviceStartPending || state == serviceStopPending) {
		s.CheckPoint++
	} else {
		s.CheckPoint = 0
	}
	s.CurrentState = state
	s.WaitHint = uint32(wait / time.Millisecond)
	s.ControlsAccepted = 0
	if state == serviceRunning {
		s.ControlsAccepted = serviceAcceptStop | serviceAcceptShutdown
	}
	s.Win32ExitCode, s.ServiceSpecificExitCode = 0, 0
	if exitErr != nil {
		s.Win32ExitCode, s.ServiceSpecificExitCode = errorServiceSpecificError, exitCodeServiceFailed
	}
	if svc.handle != 0 {
		_, _, _ = procSetServiceStatus.Call(svc.handle, uintptr(unsafe.Pointer(s)))
	}
}

// serviceHandler is HandlerEx.
func serviceHandler(control, _, _, _ uintptr) uintptr {
	switch control {
	case serviceControlStop, serviceControlShutdown:
		svc.mu.Lock()
		cancel, already := svc.cancel, svc.status.CurrentState == serviceStopPending
		if !already {
			setStateLocked(serviceStopPending, stopWaitHint, nil)
		}
		svc.mu.Unlock()
		if !already && cancel != nil {
			cancel()
			go stopCheckpoints()
		}
		return 0
	case serviceControlInterrogate:
		svc.mu.Lock()
		setStateLocked(svc.status.CurrentState, time.Duration(svc.status.WaitHint)*time.Millisecond, nil)
		svc.mu.Unlock()
		return 0
	}
	return errorCallNotImplemented
}

// stopCheckpoints tells the SCM the stop is progressing (the second snapshot
// of a running session can take a while).
func stopCheckpoints() {
	t := time.NewTicker(stopCheckpointEvery)
	defer t.Stop()
	for {
		select {
		case <-svc.stopped:
			return
		case <-t.C:
			svc.mu.Lock()
			if svc.status.CurrentState == serviceStopPending {
				setStateLocked(serviceStopPending, stopWaitHint, nil)
			}
			svc.mu.Unlock()
		}
	}
}

// serviceMain is ServiceMain; the SCM calls it on its own thread.
func serviceMain(_, _ uintptr) uintptr {
	h, _, err := procRegisterServiceCtrlHandlerExW.Call(uintptr(unsafe.Pointer(svc.name)), syscall.NewCallback(serviceHandler), 0)
	if h == 0 {
		svc.err = fmt.Errorf("RegisterServiceCtrlHandlerExW: %w", err)
		close(svc.stopped)
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	svc.mu.Lock()
	svc.handle, svc.cancel = h, cancel
	setStateLocked(serviceStartPending, startWaitHint, nil)
	svc.mu.Unlock()

	var readyOnce sync.Once
	runErr := svc.run(ctx, func() { readyOnce.Do(func() { setState(serviceRunning, 0, nil) }) })
	cancel()
	svc.err = runErr
	close(svc.stopped)
	setState(serviceStopped, 0, runErr) // the SCM may end the process after this
	return 0
}

// runAsService connects to the SCM and runs run until the service is
// stopped. run must call ready once it is working.
func runAsService(name string, run func(ctx context.Context, ready func()) error) error {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	svc.name, svc.run, svc.stopped = n, run, make(chan struct{})
	table := []serviceTableEntry{{name: n, proc: syscall.NewCallback(serviceMain)}, {}}
	r, _, callErr := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		var errno syscall.Errno
		if errors.As(callErr, &errno) && errno == errorFailedServiceControllerConnect {
			return usageError{`"regwatch service" is started by the Service Control Manager; ` +
				`install it with scripts/Install-RegWatch.ps1, or use "regwatch run" in a console`}
		}
		return fmt.Errorf("StartServiceCtrlDispatcherW: %w", callErr)
	}
	<-svc.stopped
	return svc.err
}
