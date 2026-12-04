// SPDX-License-Identifier: MIT

package etw

import (
	"encoding/binary"
	"testing"
	"time"
)

func le64(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

func fields(m map[string][]byte) props {
	return func(name string) ([]byte, bool) { b, ok := m[name]; return b, ok }
}

func TestDecodeRegistry(t *testing.T) {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		id   uint16
		in   map[string][]byte
		want RegEvent
	}{
		{"create new", idRegCreateKey, map[string][]byte{
			"BaseObject": le64(0xffff8001_00001000), "KeyObject": le64(0xffff8001_00002000),
			"Status": le32(0), "Disposition": le32(RegCreatedNewKey),
			"BaseName": wstr("", true), "RelativeName": wstr(`SOFTWARE\Contoso\Widget`, true),
		}, RegEvent{Op: RegCreateKey, BaseObject: 0xffff8001_00001000, KeyObject: 0xffff8001_00002000,
			Disposition: RegCreatedNewKey, RelativeName: `SOFTWARE\Contoso\Widget`}},
		{"open absolute", idRegOpenKey, map[string][]byte{
			"BaseObject": le64(0), "KeyObject": le64(0x10), "Status": le32(0),
			"RelativeName": wstr(`\REGISTRY\MACHINE`, true),
		}, RegEvent{Op: RegOpenKey, KeyObject: 0x10, RelativeName: `\REGISTRY\MACHINE`}},
		{"open failed, 32-bit pointers", idRegOpenKey, map[string][]byte{
			"BaseObject": le32(0x20), "KeyObject": le32(0x30), "Status": le32(0xC0000034),
			"RelativeName": wstr(`Missing`, true),
		}, RegEvent{Op: RegOpenKey, BaseObject: 0x20, KeyObject: 0x30, Status: 0xC0000034, RelativeName: "Missing"}},
		{"set value", idRegSetValue, map[string][]byte{
			"KeyObject": le64(0x40), "Status": le32(0), "KeyName": wstr("", true), "ValueName": wstr("InstallDir", true),
			"Type": le32(1), "CapturedData": []byte{1, 2},
		}, RegEvent{Op: RegSetValue, KeyObject: 0x40, ValueName: "InstallDir"}},
		{"set default value", idRegSetValue, map[string][]byte{
			"KeyObject": le64(0x40), "ValueName": wstr("", true),
		}, RegEvent{Op: RegSetValue, KeyObject: 0x40}},
		{"delete value", idRegDeleteValue, map[string][]byte{
			"KeyObject": le64(0x41), "Status": le32(0), "ValueName": wstr("Old", true),
		}, RegEvent{Op: RegDeleteValue, KeyObject: 0x41, ValueName: "Old"}},
		{"delete key with name", idRegDeleteKey, map[string][]byte{
			"KeyObject": le64(0x42), "KeyName": wstr(`\REGISTRY\USER\S-1-5-21-1\Software\Contoso`, true),
		}, RegEvent{Op: RegDeleteKey, KeyObject: 0x42, KeyName: `\REGISTRY\USER\S-1-5-21-1\Software\Contoso`}},
		{"no fields at all", idRegSetValue, map[string][]byte{}, RegEvent{Op: RegSetValue}},
	}
	for _, c := range cases {
		got, ok := decodeRegistry(c.id, 1234, at, fields(c.in))
		if !ok {
			t.Errorf("%s: not decoded", c.name)
			continue
		}
		c.want.PID, c.want.Time = 1234, at
		if got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
	for _, id := range []uint16{0, 4, 7, 8, 9, 13, 999} {
		if _, ok := decodeRegistry(id, 1, at, fields(nil)); ok {
			t.Errorf("event id %d decoded, want ignored", id)
		}
	}
}

func TestRegOpString(t *testing.T) {
	for op, want := range map[RegOp]string{RegCreateKey: "create_key", RegOpenKey: "open_key",
		RegDeleteKey: "delete_key", RegSetValue: "set_value", RegDeleteValue: "delete_value", 0: "unknown"} {
		if op.String() != want {
			t.Errorf("%d.String() = %q, want %q", op, op.String(), want)
		}
	}
}

func TestKeywordMask(t *testing.T) {
	var all uint64
	for _, v := range RegistryKeywordNames {
		all |= v
	}
	if all != KeywordsRegistry || KeywordsRegistry != 0x7300 {
		t.Errorf("mask = %#x, names give %#x, want 0x7300", KeywordsRegistry, all)
	}
}

// fieldInfoArray builds a PROVIDER_FIELD_INFOARRAY like Windows does.
func fieldInfoArray(entries []FieldInfo) []byte {
	head := 8 + 16*len(entries)
	buf := make([]byte, head)
	binary.LittleEndian.PutUint32(buf, uint32(len(entries)))
	for i, e := range entries {
		at := 8 + i*16
		binary.LittleEndian.PutUint32(buf[at:], uint32(len(buf)))
		binary.LittleEndian.PutUint64(buf[at+8:], e.Value)
		buf = append(buf, wstr(e.Name, true)...)
	}
	return buf
}

func TestParseFieldInfo(t *testing.T) {
	in := []FieldInfo{{"CloseKey", 0x1}, {"SetValueKey", 0x100}, {"CreateKey", 0x1000}}
	got := parseFieldInfo(fieldInfoArray(in))
	if len(got) != len(in) {
		t.Fatalf("got %d entries, want %d", len(got), len(in))
	}
	for i := range in {
		if got[i] != in[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], in[i])
		}
	}
	// Truncated or lying buffers must not panic.
	b := fieldInfoArray(in)
	for n := 0; n < len(b); n++ {
		_ = parseFieldInfo(b[:n])
	}
	bad := fieldInfoArray(in)
	binary.LittleEndian.PutUint32(bad, 1000)
	binary.LittleEndian.PutUint32(bad[8:], 1<<30)
	if got := parseFieldInfo(bad); len(got) < 3 || got[0].Name != "" || got[1].Name != "SetValueKey" {
		t.Errorf("bad offsets: %+v", got)
	}
}
