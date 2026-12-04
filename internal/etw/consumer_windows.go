// SPDX-License-Identifier: MIT

//go:build windows && (amd64 || arm64)

package etw

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// The structures below follow evntrace.h/evntcons.h for 64-bit Windows;
// consumer_windows_test.go checks their sizes and offsets.

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              syscall.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type eventTraceHeader struct {
	Size           uint16
	FieldTypeFlags uint16
	Version        uint32
	ThreadID       uint32
	ProcessID      uint32
	TimeStamp      int64
	GUID           syscall.GUID
	ProcessorTime  uint64
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGUID       syscall.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGUID    syscall.GUID
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           [172]byte
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfile struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

type eventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadID        uint32
	ProcessID       uint32
	TimeStamp       int64
	ProviderID      syscall.GUID
	EventDescriptor eventDescriptor
	ProcessorTime   uint64
	ActivityID      syscall.GUID
}

type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     uint32
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          unsafe.Pointer
	UserContext       uintptr
}

type propertyDataDescriptor struct {
	PropertyName uint64
	ArrayIndex   uint32
	Reserved     uint32
}

const (
	wnodeFlagTracedGUID       = 0x00020000
	eventTraceRealTimeMode    = 0x00000100
	eventTraceUseMsFlushTimer = 0x00000010
	eventTraceControlStop     = 1
	eventControlCodeEnable    = 1
	traceLevelInformation     = 4
	traceLevelVerbose         = 5
	processTraceModeRealTime  = 0x00000100
	processTraceModeEventRec  = 0x10000000
	invalidProcessTraceHandle = ^uint64(0)

	errorAccessDenied       = 5
	errorInvalidParameter   = 87
	errorAlreadyExists      = 183
	errorInsufficientBuf    = 122
	errorCancelled          = 1223
	eventKeywordInformation = 0 // EVENT_FIELD_TYPE

	processQueryLimitedInformation = 0x1000
	processCommandLineInformation  = 60
	statusInfoLengthMismatch       = 0xC0000004
	statusBufferTooSmall           = 0xC0000023
)

// Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}.
var kernelProcessGUID = syscall.GUID{Data1: 0x22FB2CD6, Data2: 0x0E7B, Data3: 0x422B,
	Data4: [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}

// Microsoft-Windows-Kernel-Registry {70EB4F03-C1DE-4F73-A051-33D13D5413BD}.
var kernelRegistryGUID = syscall.GUID{Data1: 0x70EB4F03, Data2: 0xC1DE, Data3: 0x4F73,
	Data4: [8]byte{0xA0, 0x51, 0x33, 0xD1, 0x3D, 0x54, 0x13, 0xBD}}

// Microsoft-Windows-Kernel-File {EDD08927-9CC4-4E65-B970-C2560FB5C289}.
var kernelFileGUID = syscall.GUID{Data1: 0xEDD08927, Data2: 0x9CC4, Data3: 0x4E65,
	Data4: [8]byte{0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}}

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	tdh      = syscall.NewLazyDLL("tdh.dll")
	ntdll    = syscall.NewLazyDLL("ntdll.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procStartTraceW                = advapi32.NewProc("StartTraceW")
	procControlTraceW              = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2             = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW                 = advapi32.NewProc("OpenTraceW")
	procProcessTrace               = advapi32.NewProc("ProcessTrace")
	procCloseTrace                 = advapi32.NewProc("CloseTrace")
	procTdhGetPropertySize         = tdh.NewProc("TdhGetPropertySize")
	procTdhGetProperty             = tdh.NewProc("TdhGetProperty")
	procTdhEnumProviderFieldInfo   = tdh.NewProc("TdhEnumerateProviderFieldInformation")
	procNtQueryInformationProcess  = ntdll.NewProc("NtQueryInformationProcess")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procQueryDosDeviceW            = kernel32.NewProc("QueryDosDeviceW")
	procGetLongPathNameW           = kernel32.NewProc("GetLongPathNameW")
)

// DefaultSessionName is the name of the private real-time trace session.
const DefaultSessionName = "RegWatch Process Events"

// DefaultRegistrySessionName is the name of the registry trace session.
const DefaultRegistrySessionName = "RegWatch Registry Events"

// DefaultFileSessionName is the name of the folder trace session.
const DefaultFileSessionName = "RegWatch Folder Events"

// KernelProcess consumes Microsoft-Windows-Kernel-Process in a private
// real-time session (StartTrace/EnableTraceEx2/OpenTrace/ProcessTrace).
// Image paths are DOS paths; the command line is read from the new process
// right after its start event (empty if it already exited).
type KernelProcess struct {
	// SessionName defaults to DefaultSessionName. A stale session of the
	// same name (left by a crash) is stopped and replaced.
	SessionName string
	// Ready is called once events are being delivered.
	Ready func()
}

// KernelRegistry consumes Microsoft-Windows-Kernel-Registry (create, open,
// delete key, set and delete value) in its own real-time session. It runs
// only while a session is monitored: the provider reports every registry
// write on the system.
type KernelRegistry struct {
	// SessionName defaults to DefaultRegistrySessionName.
	SessionName string
	// Ready is called once events are being delivered.
	Ready func()
	// Stopped receives the session statistics when Run ends.
	Stopped func(RegistryStats)
}

// KernelFile consumes Microsoft-Windows-Kernel-File (create requests and
// their results) in its own real-time session and emits the folders that
// were new. It runs only while a session is monitored: the provider reports
// every file open on the system.
type KernelFile struct {
	// SessionName defaults to DefaultFileSessionName.
	SessionName string
	// Ready is called once events are being delivered.
	Ready func()
	// Stopped receives the session statistics when Run ends.
	Stopped func(FileStats)
}

// The callback is created once: Windows limits the number of callbacks a
// process can create, and each Run finds its handler by UserContext.
var (
	callbackOnce sync.Once
	callbackPtr  uintptr
	consumers    sync.Map // uintptr -> func(*eventRecord)
	consumerSeq  atomic.Uintptr
)

func eventRecordCallback(rec *eventRecord) uintptr {
	if h, ok := consumers.Load(rec.UserContext); ok {
		h.(func(*eventRecord))(rec)
	}
	return 0
}

// Run implements Source. It blocks until ctx is cancelled (returns nil) or
// the trace fails.
func (k KernelProcess) Run(ctx context.Context, emit func(Event)) error {
	name := k.SessionName
	if name == "" {
		name = DefaultSessionName
	}
	devices := dosDevices()
	handle := func(rec *eventRecord) { handleProcess(rec, devices, emit) }
	_, err := runTrace(ctx, name, provider{kernelProcessGUID, traceLevelInformation, keywordProcess, false}, k.Ready, handle)
	return err
}

// Run implements RegistrySource. It blocks until ctx is cancelled (returns
// nil) or the trace fails.
func (k KernelRegistry) Run(ctx context.Context, emit func(RegEvent)) error {
	name := k.SessionName
	if name == "" {
		name = DefaultRegistrySessionName
	}
	var events atomic.Uint64
	handle := func(rec *eventRecord) {
		h := &rec.EventHeader
		if h.ProviderID != kernelRegistryGUID {
			return
		}
		events.Add(1)
		e, ok := decodeRegistry(h.EventDescriptor.ID, h.ProcessID, fromFiletime(h.TimeStamp),
			func(name string) ([]byte, bool) { return property(rec, name) })
		if !ok {
			return
		}
		if e.Time.IsZero() {
			e.Time = time.Now().UTC()
		}
		emit(e)
	}
	st, err := runTrace(ctx, name, provider{kernelRegistryGUID, traceLevelVerbose, KeywordsRegistry, true}, k.Ready, handle)
	st.Events = events.Load()
	if k.Stopped != nil {
		k.Stopped(st)
	}
	return err
}

// Run implements FileSource. It blocks until ctx is cancelled (returns nil)
// or the trace fails.
func (k KernelFile) Run(ctx context.Context, emit func(DirCreated)) error {
	name := k.SessionName
	if name == "" {
		name = DefaultFileSessionName
	}
	devices := dosDevices()
	c := newDirCorrelator(correlatorSize)
	var st FileStats // only touched by the trace's callback thread until Run ends
	out := func(d DirCreated, ok bool) {
		if !ok {
			return
		}
		st.Created++
		if d.Time.IsZero() {
			d.Time = time.Now().UTC()
		}
		d.Path = longPath(DOSPath(d.Path, devices))
		emit(d)
	}
	handle := func(rec *eventRecord) {
		h := &rec.EventHeader
		if h.ProviderID != kernelFileGUID {
			return
		}
		st.Events++
		switch h.EventDescriptor.ID {
		case idFileCreate:
			if e, ok := parseFileCreate(userData(rec)); ok {
				if e.IsDirCreate() {
					st.DirCreates++
				}
				out(c.create(e, h.ProcessID, fromFiletime(h.TimeStamp)))
			}
		case idFileOperationEnd:
			if e, ok := parseFileOpEnd(userData(rec)); ok {
				out(c.end(e, fromFiletime(h.TimeStamp)))
			}
		}
	}
	ts, err := runTrace(ctx, name, provider{kernelFileGUID, traceLevelVerbose, KeywordsFile, true}, k.Ready, handle)
	st.EventsLost, st.BuffersLost = ts.EventsLost, ts.BuffersLost
	if k.Stopped != nil {
		k.Stopped(st)
	}
	return err
}

// LongPath expands 8.3 short names in an existing path (see longPath).
func LongPath(p string) string { return longPath(p) }

// longPath expands 8.3 short names (C:\Users\RUNNER~1) to the long names
// the folder listing reports. It needs the folder to exist; a path that
// cannot be expanded is returned unchanged.
func longPath(p string) string {
	if !strings.Contains(p, "~") || len(p) < 3 || p[1] != ':' {
		return p
	}
	in, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, 512)
	for {
		n, _, _ := procGetLongPathNameW.Call(uintptr(unsafe.Pointer(in)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		switch {
		case n == 0:
			return p
		case int(n) > len(buf):
			buf = make([]uint16, n)
		default:
			return syscall.UTF16ToString(buf[:n])
		}
	}
}

// userData is the event payload; it is only valid during the callback.
func userData(rec *eventRecord) []byte {
	if rec.UserData == nil || rec.UserDataLength == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(rec.UserData), rec.UserDataLength)
}

type provider struct {
	guid     syscall.GUID
	level    uintptr
	keywords uint64
	// busy: the provider reports events all the time (registry, files), so
	// ready waits for the first one. A real-time session drops events that
	// arrive before ProcessTrace has attached; the live tests lost folders
	// created right after an early ready.
	busy bool
}

// firstEventWait bounds how long a busy provider's ready waits for the
// first event.
const firstEventWait = 3 * time.Second

// runTrace starts a private real-time session for one provider and feeds
// its events to handle until ctx ends (nil) or the trace fails. The returned
// statistics come from stopping the session.
func runTrace(ctx context.Context, name string, p provider, ready func(), handle func(*eventRecord)) (RegistryStats, error) {
	callbackOnce.Do(func() { callbackPtr = syscall.NewCallback(eventRecordCallback) })
	var st RegistryStats
	name16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return st, err
	}

	session, err := startSession(name)
	if err != nil {
		return st, err
	}
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			st = stopSession(name)
		}
	}
	defer stop()

	r, _, _ := procEnableTraceEx2.Call(uintptr(session), uintptr(unsafe.Pointer(&p.guid)),
		eventControlCodeEnable, p.level, uintptr(p.keywords), 0, 0, 0)
	if r != 0 {
		return st, fmt.Errorf("etw: EnableTraceEx2: %w", syscall.Errno(r))
	}

	var readyOnce sync.Once
	signal := func() {
		if ready != nil {
			readyOnce.Do(ready)
		}
	}
	h0 := handle
	if p.busy {
		var seen atomic.Bool
		h0 = func(rec *eventRecord) {
			if !seen.Load() && rec.EventHeader.ProviderID == p.guid {
				seen.Store(true)
				signal()
			}
			handle(rec)
		}
	}
	id := consumerSeq.Add(1)
	consumers.Store(id, h0)
	defer consumers.Delete(id)

	logfile := eventTraceLogfile{
		LoggerName:          name16,
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRec,
		EventRecordCallback: callbackPtr,
		Context:             id,
	}
	h, _, err := procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile)))
	if uint64(h) == invalidProcessTraceHandle {
		return st, fmt.Errorf("etw: OpenTrace: %w", err)
	}
	th := uint64(h)
	done := make(chan error, 1)
	go func() {
		r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&th)), 1, 0, 0)
		if r != 0 && r != errorCancelled {
			done <- fmt.Errorf("etw: ProcessTrace: %w", syscall.Errno(r))
			return
		}
		done <- errors.New("etw: trace session ended")
	}()
	if !p.busy {
		signal()
	} else {
		t := time.AfterFunc(firstEventWait, signal) // an idle machine: go on anyway
		defer t.Stop()
	}

	select {
	case err := <-done:
		procCloseTrace.Call(uintptr(th))
		return st, err
	case <-ctx.Done():
		// Stopping the session first flushes the last buffers to us.
		stop()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		procCloseTrace.Call(uintptr(th))
		return st, nil
	}
}

// newProperties allocates EVENT_TRACE_PROPERTIES followed by room for the
// session name, 8-byte aligned.
func newProperties(name string) *eventTraceProperties {
	size := unsafe.Sizeof(eventTraceProperties{}) + uintptr(len(name)+1)*2*2
	buf := make([]uint64, (size+7)/8)
	p := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	p.Wnode.BufferSize = uint32(len(buf) * 8)
	p.Wnode.Flags = wnodeFlagTracedGUID
	p.Wnode.ClientContext = 2 // system time stamps
	p.LoggerNameOffset = uint32(unsafe.Sizeof(eventTraceProperties{}))
	return p
}

func startSession(name string) (uint64, error) {
	name16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	try := func() (uint64, uintptr) {
		// A 100 ms flush timer keeps the delay between a process start and
		// its event short (fewer early installer writes before the suspend).
		p := newProperties(name)
		p.LogFileMode = eventTraceRealTimeMode | eventTraceUseMsFlushTimer
		p.FlushTimer = 100
		p.BufferSize = 64
		var h uint64
		r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(name16)), uintptr(unsafe.Pointer(p)))
		if r == errorInvalidParameter {
			// Older Windows without millisecond flush timers: 1 s.
			p = newProperties(name)
			p.LogFileMode, p.FlushTimer, p.BufferSize = eventTraceRealTimeMode, 1, 64
			r, _, _ = procStartTraceW.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(name16)), uintptr(unsafe.Pointer(p)))
		}
		return h, r
	}
	h, r := try()
	if r == errorAlreadyExists {
		stopSession(name) // left over from a crash
		h, r = try()
	}
	switch r {
	case 0:
		return h, nil
	case errorAccessDenied:
		return 0, ErrAccessDenied
	default:
		return 0, fmt.Errorf("etw: StartTrace %q: %w", name, syscall.Errno(r))
	}
}

// stopSession stops a session by name and returns its loss counters.
func stopSession(name string) RegistryStats {
	name16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return RegistryStats{}
	}
	p := newProperties(name)
	r, _, _ := procControlTraceW.Call(0, uintptr(unsafe.Pointer(name16)), uintptr(unsafe.Pointer(p)), eventTraceControlStop)
	if r != 0 {
		return RegistryStats{}
	}
	return RegistryStats{EventsLost: p.EventsLost, BuffersLost: p.RealTimeBuffersLost}
}

// Property names for TdhGetProperty, kept alive for the life of the process.
var propNames = map[string]*uint16{}

func init() {
	for _, n := range append(append([]string{"ProcessID", "ParentProcessID", "ImageName"}, regPropNames...), filePropNames...) {
		p, _ := syscall.UTF16PtrFromString(n)
		propNames[n] = p
	}
}

func handleProcess(rec *eventRecord, devices map[string]string, emit func(Event)) {
	h := &rec.EventHeader
	if h.ProviderID != kernelProcessGUID {
		return
	}
	id := h.EventDescriptor.ID
	if id != idProcessStart && id != idProcessStop {
		return
	}
	e, ok := decode(id, fromFiletime(h.TimeStamp), func(name string) ([]byte, bool) { return property(rec, name) })
	if !ok {
		return
	}
	if e.Kind == ProcessStart {
		image, cmd := processInfo(e.PID)
		if image == "" {
			image = DOSPath(e.Image, devices)
		}
		e.Image, e.CommandLine = image, cmd
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	emit(e)
}

func property(rec *eventRecord, name string) ([]byte, bool) {
	n, ok := propNames[name]
	if !ok {
		return nil, false
	}
	d := propertyDataDescriptor{PropertyName: uint64(uintptr(unsafe.Pointer(n))), ArrayIndex: 0xFFFFFFFF}
	var size uint32
	r, _, _ := procTdhGetPropertySize.Call(uintptr(unsafe.Pointer(rec)), 0, 0, 1,
		uintptr(unsafe.Pointer(&d)), uintptr(unsafe.Pointer(&size)))
	if r != 0 || size == 0 || size > 1<<16 {
		return nil, false
	}
	buf := make([]byte, size)
	r, _, _ = procTdhGetProperty.Call(uintptr(unsafe.Pointer(rec)), 0, 0, 1,
		uintptr(unsafe.Pointer(&d)), uintptr(size), uintptr(unsafe.Pointer(&buf[0])))
	if r != 0 {
		return nil, false
	}
	return buf, true
}

// processInfo reads the DOS image path and the command line of a running
// process. Both are empty when the process is gone or not accessible.
func processInfo(pid uint32) (image, cmd string) {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return "", ""
	}
	defer syscall.CloseHandle(h)

	name := make([]uint16, 1024)
	n := uint32(len(name))
	if r, _, _ := procQueryFullProcessImageNameW.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&n))); r != 0 {
		image = syscall.UTF16ToString(name[:n])
	}

	size := uint32(2048)
	for range 3 {
		buf := make([]uint64, (size+7)/8) // 8-byte aligned for UNICODE_STRING
		b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(buf)*8)
		var ret uint32
		st, _, _ := procNtQueryInformationProcess.Call(uintptr(h), processCommandLineInformation,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&ret)))
		if st == statusInfoLengthMismatch || st == statusBufferTooSmall {
			if ret <= size {
				return image, ""
			}
			size = ret
			continue
		}
		if st != 0 {
			return image, ""
		}
		cmd, _ = commandLineFrom(b, uintptr(unsafe.Pointer(&buf[0])))
		return image, cmd
	}
	return image, ""
}

// dosDevices maps kernel device names to drive letters (\Device\HarddiskVolume3
// -> C:) and \SystemRoot to the Windows directory.
func dosDevices() map[string]string {
	m := map[string]string{}
	buf := make([]uint16, 1024)
	for d := 'A'; d <= 'Z'; d++ {
		drive := string(d) + ":"
		p, _ := syscall.UTF16PtrFromString(drive)
		r, _, _ := procQueryDosDeviceW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if r == 0 {
			continue
		}
		if target := syscall.UTF16ToString(buf); target != "" {
			m[target] = drive
		}
	}
	if root := os.Getenv("SystemRoot"); root != "" {
		m[`\SystemRoot`] = root
	}
	return m
}

// providerKeywords lists the keyword table of an installed provider's
// manifest (TdhEnumerateProviderFieldInformation).
func providerKeywords(guid syscall.GUID) ([]FieldInfo, error) {
	size := uint32(4096)
	for range 3 {
		buf := make([]uint64, (size+7)/8)
		r, _, _ := procTdhEnumProviderFieldInfo.Call(uintptr(unsafe.Pointer(&guid)), eventKeywordInformation,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
		switch r {
		case 0:
			return parseFieldInfo(unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(buf)*8)), nil
		case errorInsufficientBuf:
			continue
		default:
			return nil, fmt.Errorf("etw: TdhEnumerateProviderFieldInformation: %w", syscall.Errno(r))
		}
	}
	return nil, errors.New("etw: keyword table keeps growing")
}
