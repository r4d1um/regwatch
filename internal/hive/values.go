// SPDX-License-Identifier: MIT

package hive

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// TypeName returns the REG_* name of a value type.
func TypeName(t uint32) string {
	names := map[uint32]string{
		RegNone: "REG_NONE", RegSZ: "REG_SZ", RegExpandSZ: "REG_EXPAND_SZ",
		RegBinary: "REG_BINARY", RegDWORD: "REG_DWORD", RegDWORDBigEndian: "REG_DWORD_BIG_ENDIAN",
		RegLink: "REG_LINK", RegMultiSZ: "REG_MULTI_SZ", RegResourceList: "REG_RESOURCE_LIST",
		RegFullResourceDesc: "REG_FULL_RESOURCE_DESCRIPTOR", RegResourceReqList: "REG_RESOURCE_REQUIREMENTS_LIST",
		RegQWORD: "REG_QWORD",
	}
	if n, ok := names[t]; ok {
		return n
	}
	return fmt.Sprintf("REG_0x%X", t)
}

// EncodeString encodes s as UTF-16LE with a terminating NUL (REG_SZ data).
func EncodeString(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, (len(u)+1)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}

// EncodeMulti encodes REG_MULTI_SZ data.
func EncodeMulti(ss []string) []byte {
	var b []byte
	for _, s := range ss {
		b = append(b, EncodeString(s)...)
	}
	return append(b, 0, 0)
}

// EncodeDWORD encodes REG_DWORD data.
func EncodeDWORD(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// EncodeQWORD encodes REG_QWORD data.
func EncodeQWORD(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

// DecodeString decodes UTF-16LE data. ok is false when the data is not a
// clean string (odd length, missing terminator or embedded NULs), in which
// case callers should show or export it as hex.
func DecodeString(b []byte) (s string, ok bool) {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	clean := len(b)%2 == 0 && len(u) > 0 && u[len(u)-1] == 0
	if n := indexZero(u); n >= 0 {
		if n != len(u)-1 {
			clean = false
		}
		u = u[:n]
	}
	return string(utf16.Decode(u)), clean
}

func indexZero(u []uint16) int {
	for i, c := range u {
		if c == 0 {
			return i
		}
	}
	return -1
}

// DecodeMulti decodes REG_MULTI_SZ data into its strings.
func DecodeMulti(b []byte) []string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	var out []string
	start := 0
	for i, c := range u {
		if c == 0 {
			if i == start {
				break // empty string ends the list
			}
			out = append(out, string(utf16.Decode(u[start:i])))
			start = i + 1
		}
	}
	if start < len(u) && indexZero(u[start:]) < 0 {
		out = append(out, string(utf16.Decode(u[start:])))
	}
	return out
}

// Display renders value data for humans; long binary data is cut to limit bytes
// (limit <= 0 means no limit).
func Display(t uint32, d []byte, limit int) string {
	switch t {
	case RegSZ, RegExpandSZ, RegLink:
		if s, ok := DecodeString(d); ok || len(d)%2 == 0 {
			return s
		}
	case RegMultiSZ:
		return strings.Join(DecodeMulti(d), " | ")
	case RegDWORD:
		if len(d) == 4 {
			v := binary.LittleEndian.Uint32(d)
			return fmt.Sprintf("0x%08x (%d)", v, v)
		}
	case RegDWORDBigEndian:
		if len(d) == 4 {
			v := binary.BigEndian.Uint32(d)
			return fmt.Sprintf("0x%08x (%d)", v, v)
		}
	case RegQWORD:
		if len(d) == 8 {
			v := binary.LittleEndian.Uint64(d)
			return fmt.Sprintf("0x%016x (%d)", v, v)
		}
	}
	return HexDump(d, limit)
}

// HexDump renders bytes as space-separated hex, cut to limit bytes.
func HexDump(d []byte, limit int) string {
	var sb strings.Builder
	n := len(d)
	if limit > 0 && n > limit {
		n = limit
	}
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02x", d[i])
	}
	if n < len(d) {
		fmt.Fprintf(&sb, " ... (%d bytes)", len(d))
	}
	return sb.String()
}
