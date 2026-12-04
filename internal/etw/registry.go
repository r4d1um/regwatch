// SPDX-License-Identifier: MIT

package etw

import (
	"context"
	"encoding/binary"
	"time"
)

// Registry events come from Microsoft-Windows-Kernel-Registry. They are only
// used to say which process wrote a change; the snapshots stay the source of
// truth for what changed.

// RegOp is the registry operation of a RegEvent.
type RegOp int

const (
	// RegCreateKey is NtCreateKey (also when it opened an existing key; see
	// RegEvent.Disposition).
	RegCreateKey RegOp = iota + 1
	// RegOpenKey is NtOpenKey.
	RegOpenKey
	// RegDeleteKey is NtDeleteKey.
	RegDeleteKey
	// RegSetValue is NtSetValueKey.
	RegSetValue
	// RegDeleteValue is NtDeleteValueKey.
	RegDeleteValue
)

func (o RegOp) String() string {
	switch o {
	case RegCreateKey:
		return "create_key"
	case RegOpenKey:
		return "open_key"
	case RegDeleteKey:
		return "delete_key"
	case RegSetValue:
		return "set_value"
	case RegDeleteValue:
		return "delete_value"
	}
	return "unknown"
}

// Disposition values of a RegCreateKey event.
const (
	RegCreatedNewKey     = 1 // REG_CREATED_NEW_KEY
	RegOpenedExistingKey = 2 // REG_OPENED_EXISTING_KEY
)

// RegEvent is one registry operation.
//
// Key handles are identified by KeyObject, the kernel address of the key
// object behind the handle. Create and open events name the key relative to
// BaseObject (0 for an absolute \REGISTRY\... name); set, delete-value and
// delete-key events only carry KeyObject, so the path is resolved from the
// earlier create or open (internal/reglog does that).
type RegEvent struct {
	Op           RegOp
	Time         time.Time
	PID          uint32
	KeyObject    uint64
	BaseObject   uint64
	Status       uint32 // NTSTATUS, 0 = success
	Disposition  uint32 // create only
	BaseName     string
	RelativeName string
	KeyName      string // set/delete events; often empty
	ValueName    string
}

// RegistryStats is what the trace session reports when it stops.
type RegistryStats struct {
	Events      uint64 // registry events received (all processes)
	EventsLost  uint32 // events dropped because the buffers were full
	BuffersLost uint32 // real-time buffers the consumer did not read in time
}

// RegistrySource streams registry events until ctx is cancelled.
type RegistrySource interface {
	Run(ctx context.Context, emit func(RegEvent)) error
}

// Event IDs and keywords of Microsoft-Windows-Kernel-Registry
// {70EB4F03-C1DE-4F73-A051-33D13D5413BD}, as listed by
// "logman query providers Microsoft-Windows-Kernel-Registry". The live test
// checks the keyword names against the manifest on the CI runner.
const (
	idRegCreateKey   = 1
	idRegOpenKey     = 2
	idRegDeleteKey   = 3
	idRegSetValue    = 5
	idRegDeleteValue = 6

	KeywordRegSetValueKey    = 0x100
	KeywordRegDeleteValueKey = 0x200
	KeywordRegCreateKey      = 0x1000
	KeywordRegOpenKey        = 0x2000
	KeywordRegDeleteKey      = 0x4000

	// KeywordsRegistry is what RegWatch enables: writes plus the create and
	// open events that name the keys. Reads (query, enumerate) stay off.
	KeywordsRegistry = KeywordRegSetValueKey | KeywordRegDeleteValueKey |
		KeywordRegCreateKey | KeywordRegOpenKey | KeywordRegDeleteKey
)

// RegistryKeywordNames maps the keyword names in the provider manifest to
// the masks above.
var RegistryKeywordNames = map[string]uint64{
	"SetValueKey":    KeywordRegSetValueKey,
	"DeleteValueKey": KeywordRegDeleteValueKey,
	"CreateKey":      KeywordRegCreateKey,
	"OpenKey":        KeywordRegOpenKey,
	"DeleteKey":      KeywordRegDeleteKey,
}

// regPropNames are the event fields read by name.
var regPropNames = []string{"KeyObject", "BaseObject", "Status", "Disposition",
	"BaseName", "RelativeName", "KeyName", "ValueName"}

// ptr reads a pointer-sized field (8 bytes on 64-bit, 4 on 32-bit traces).
func ptr(b []byte) uint64 {
	switch {
	case len(b) >= 8:
		return binary.LittleEndian.Uint64(b)
	case len(b) >= 4:
		return uint64(binary.LittleEndian.Uint32(b))
	}
	return 0
}

// decodeRegistry builds a RegEvent from a Kernel-Registry event. Other event
// IDs give ok=false. Missing fields stay zero; a missing Status counts as
// success.
func decodeRegistry(id uint16, pid uint32, at time.Time, get props) (RegEvent, bool) {
	e := RegEvent{PID: pid, Time: at}
	switch id {
	case idRegCreateKey:
		e.Op = RegCreateKey
	case idRegOpenKey:
		e.Op = RegOpenKey
	case idRegDeleteKey:
		e.Op = RegDeleteKey
	case idRegSetValue:
		e.Op = RegSetValue
	case idRegDeleteValue:
		e.Op = RegDeleteValue
	default:
		return e, false
	}
	str := func(name string) string {
		b, _ := get(name)
		return utf16z(b)
	}
	b, _ := get("KeyObject")
	e.KeyObject = ptr(b)
	if b, ok := get("Status"); ok {
		e.Status, _ = u32(b)
	}
	switch e.Op {
	case RegCreateKey, RegOpenKey:
		b, _ = get("BaseObject")
		e.BaseObject = ptr(b)
		e.BaseName, e.RelativeName = str("BaseName"), str("RelativeName")
		if e.Op == RegCreateKey {
			if b, ok := get("Disposition"); ok {
				e.Disposition, _ = u32(b)
			}
		}
	case RegSetValue, RegDeleteValue:
		e.KeyName, e.ValueName = str("KeyName"), str("ValueName")
	case RegDeleteKey:
		e.KeyName = str("KeyName")
	}
	return e, true
}

// FieldInfo is one entry of a provider's keyword (or other field) table.
type FieldInfo struct {
	Name  string
	Value uint64
}

// parseFieldInfo decodes the PROVIDER_FIELD_INFOARRAY that
// TdhEnumerateProviderFieldInformation returns: a count, the field type and
// 16-byte entries (name offset, description offset, value) whose names are
// UTF-16 strings at offsets from the start of the buffer.
func parseFieldInfo(buf []byte) []FieldInfo {
	n, ok := u32(buf)
	if !ok {
		return nil
	}
	var out []FieldInfo
	for i := 0; i < int(n); i++ {
		at := 8 + i*16
		if at+16 > len(buf) {
			break
		}
		off := int(binary.LittleEndian.Uint32(buf[at:]))
		name := ""
		if off > 0 && off < len(buf) {
			name = utf16z(buf[off:])
		}
		out = append(out, FieldInfo{Name: name, Value: binary.LittleEndian.Uint64(buf[at+8:])})
	}
	return out
}
