// SPDX-License-Identifier: MIT

// Package hivetest builds small, valid regf hive files from a tree
// description. It exists so the parser and the diff can be tested with
// sample hives on any platform, without shipping real (private) hives.
package hivetest

import (
	"encoding/binary"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/r4d1um/regwatch/internal/hive"
)

// Key describes one key of a sample hive.
type Key struct {
	Name      string
	LastWrite time.Time
	Values    []Value
	Subkeys   []*Key
}

// Value describes one value of a sample hive.
type Value struct {
	Name string
	Type uint32
	Data []byte
}

// Options control how the hive is laid out, so tests can cover every list kind.
type Options struct {
	// RIChunk > 0 splits subkey lists longer than RIChunk into an "ri" index
	// of "lh" lists with at most RIChunk entries each.
	RIChunk int
	// ListKind is "lh" (default), "lf" or "li".
	ListKind string
	// Minor is the hive minor version (default 5).
	Minor uint32
}

// SZ, DWORD, ... are shorthands for building values.
func SZ(name, s string) Value { return Value{name, hive.RegSZ, hive.EncodeString(s)} }

// ExpandSZ builds a REG_EXPAND_SZ value.
func ExpandSZ(name, s string) Value { return Value{name, hive.RegExpandSZ, hive.EncodeString(s)} }

// DWORD builds a REG_DWORD value.
func DWORD(name string, v uint32) Value { return Value{name, hive.RegDWORD, hive.EncodeDWORD(v)} }

// QWORD builds a REG_QWORD value.
func QWORD(name string, v uint64) Value { return Value{name, hive.RegQWORD, hive.EncodeQWORD(v)} }

// Multi builds a REG_MULTI_SZ value.
func Multi(name string, ss ...string) Value {
	return Value{name, hive.RegMultiSZ, hive.EncodeMulti(ss)}
}

// Binary builds a REG_BINARY value.
func Binary(name string, b []byte) Value { return Value{name, hive.RegBinary, b} }

// K builds a key; children may be Value or *Key.
func K(name string, children ...any) *Key {
	k := &Key{Name: name}
	for _, c := range children {
		switch c := c.(type) {
		case Value:
			k.Values = append(k.Values, c)
		case *Key:
			k.Subkeys = append(k.Subkeys, c)
		default:
			panic("hivetest.K: child must be Value or *Key")
		}
	}
	return k
}

// Clone returns a deep copy, so a test can derive the "after" hive from "before".
func (k *Key) Clone() *Key {
	c := &Key{Name: k.Name, LastWrite: k.LastWrite}
	for _, v := range k.Values {
		c.Values = append(c.Values, Value{v.Name, v.Type, append([]byte(nil), v.Data...)})
	}
	for _, s := range k.Subkeys {
		c.Subkeys = append(c.Subkeys, s.Clone())
	}
	return c
}

// Find returns the descendant at a backslash-separated path ("" = k itself).
func (k *Key) Find(path string) *Key {
	cur := k
	if path == "" {
		return cur
	}
	for _, p := range strings.Split(path, `\`) {
		var next *Key
		for _, s := range cur.Subkeys {
			if strings.EqualFold(s.Name, p) {
				next = s
				break
			}
		}
		if next == nil {
			return nil
		}
		cur = next
	}
	return cur
}

// SetValue adds or replaces a value.
func (k *Key) SetValue(v Value) {
	for i := range k.Values {
		if strings.EqualFold(k.Values[i].Name, v.Name) {
			k.Values[i] = v
			return
		}
	}
	k.Values = append(k.Values, v)
}

// DeleteValue removes a value by name.
func (k *Key) DeleteValue(name string) {
	for i := range k.Values {
		if strings.EqualFold(k.Values[i].Name, name) {
			k.Values = append(k.Values[:i], k.Values[i+1:]...)
			return
		}
	}
}

// DeleteSubkey removes a direct subkey by name.
func (k *Key) DeleteSubkey(name string) {
	for i := range k.Subkeys {
		if strings.EqualFold(k.Subkeys[i].Name, name) {
			k.Subkeys = append(k.Subkeys[:i], k.Subkeys[i+1:]...)
			return
		}
	}
}

// DefaultTime is used for keys without a LastWrite.
var DefaultTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type writer struct {
	buf []byte // hbin area, offsets are relative to its start
	opt Options
	sk  uint32
	nks []uint32 // all key records, patched with the security offset at the end
}

// Write serialises the tree into a complete hive file.
func Write(root *Key, opt Options) []byte {
	if opt.ListKind == "" {
		opt.ListKind = "lh"
	}
	if opt.Minor == 0 {
		opt.Minor = 5
	}
	w := &writer{buf: make([]byte, 0x20, 1<<16), opt: opt}
	copy(w.buf, "hbin")
	// The root key must be the first cell of the first hbin, as Windows
	// writes it; some parsers (e.g. regipy) rely on that.
	rootOff := w.writeKey(root, 0, true)
	w.sk = w.writeSK()
	for _, o := range w.nks {
		binary.LittleEndian.PutUint32(w.payload(o)[44:], w.sk)
	}

	// Pad the hbin to a multiple of 4 KiB with one free cell.
	if rest := len(w.buf) % 0x1000; rest != 0 {
		pad := 0x1000 - rest
		if pad < 8 {
			pad += 0x1000
		}
		cell := make([]byte, pad)
		binary.LittleEndian.PutUint32(cell, uint32(pad)) // positive = free
		w.buf = append(w.buf, cell...)
	}
	le := binary.LittleEndian
	le.PutUint32(w.buf[4:], 0)                  // hbin offset
	le.PutUint32(w.buf[8:], uint32(len(w.buf))) // hbin size

	base := make([]byte, 0x1000)
	copy(base, "regf")
	le.PutUint32(base[4:], 1)
	le.PutUint32(base[8:], 1)
	le.PutUint64(base[12:], hive.TimeToFiletime(DefaultTime))
	le.PutUint32(base[20:], 1)
	le.PutUint32(base[24:], opt.Minor)
	le.PutUint32(base[28:], 0) // primary file
	le.PutUint32(base[32:], 1) // memory format
	le.PutUint32(base[36:], rootOff)
	le.PutUint32(base[40:], uint32(len(w.buf)))
	le.PutUint32(base[44:], 1)
	copy(base[48:112], hive.EncodeString(`\??\C:\sample\HIVE`))
	le.PutUint32(base[0x1FC:], hive.Checksum(base[:0x1FC]))
	return append(base, w.buf...)
}

// alloc appends an allocated cell holding payload and returns its offset.
func (w *writer) alloc(payload []byte) uint32 {
	size := (len(payload) + 4 + 7) &^ 7
	off := uint32(len(w.buf))
	cell := make([]byte, size)
	binary.LittleEndian.PutUint32(cell, uint32(-int32(size)))
	copy(cell[4:], payload)
	w.buf = append(w.buf, cell...)
	return off
}

func (w *writer) payload(off uint32) []byte {
	size := -int32(binary.LittleEndian.Uint32(w.buf[off:]))
	return w.buf[off+4 : off+uint32(size)]
}

func (w *writer) writeSK() uint32 {
	// Minimal self-relative security descriptor with an empty DACL.
	sd := []byte{1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0,
		2, 0, 8, 0, 0, 0, 0, 0}
	p := make([]byte, 20+len(sd))
	copy(p, "sk")
	binary.LittleEndian.PutUint32(p[12:], 1)
	binary.LittleEndian.PutUint32(p[16:], uint32(len(sd)))
	copy(p[20:], sd)
	off := w.alloc(p)
	q := w.payload(off)
	binary.LittleEndian.PutUint32(q[4:], off) // flink/blink point to itself
	binary.LittleEndian.PutUint32(q[8:], off)
	return off
}

func encodeName(name string) ([]byte, bool) {
	latin := true
	for _, r := range name {
		if r > 0xFF {
			latin = false
			break
		}
	}
	if latin {
		b := make([]byte, 0, len(name))
		for _, r := range name {
			b = append(b, byte(r))
		}
		return b, true
	}
	u := utf16.Encode([]rune(name))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b, false
}

func nameHash(name string) uint32 {
	var h uint32
	for _, r := range strings.ToUpper(name) {
		h = h*37 + uint32(r)
	}
	return h
}

func (w *writer) writeKey(k *Key, parent uint32, isRoot bool) uint32 {
	le := binary.LittleEndian
	name, compressed := encodeName(k.Name)
	p := make([]byte, 76+len(name))
	copy(p, "nk")
	flags := uint16(0)
	if compressed {
		flags |= 0x0020
	}
	if isRoot {
		flags |= 0x0004 | 0x0008
	}
	lw := k.LastWrite
	if lw.IsZero() {
		lw = DefaultTime
	}
	le.PutUint16(p[2:], flags)
	le.PutUint64(p[4:], hive.TimeToFiletime(lw))
	le.PutUint32(p[16:], parent)
	le.PutUint32(p[20:], uint32(len(k.Subkeys)))
	le.PutUint32(p[28:], 0xFFFFFFFF)
	le.PutUint32(p[32:], 0xFFFFFFFF)
	le.PutUint32(p[36:], uint32(len(k.Values)))
	le.PutUint32(p[40:], 0xFFFFFFFF)
	le.PutUint32(p[48:], 0xFFFFFFFF)
	le.PutUint16(p[72:], uint16(len(name)))
	copy(p[76:], name)
	off := w.alloc(p)
	w.nks = append(w.nks, off)

	var maxSub, maxVal, maxData uint32
	if len(k.Values) > 0 {
		offs := make([]uint32, len(k.Values))
		for i, v := range k.Values {
			offs[i] = w.writeValue(v)
			maxVal = max(maxVal, uint32(len(v.Name)*2))
			maxData = max(maxData, uint32(len(v.Data)))
		}
		lst := make([]byte, len(offs)*4)
		for i, o := range offs {
			le.PutUint32(lst[i*4:], o)
		}
		listOff := w.alloc(lst) // alloc may move w.buf: take the payload after it
		le.PutUint32(w.payload(off)[40:], listOff)
	}
	if len(k.Subkeys) > 0 {
		subs := append([]*Key(nil), k.Subkeys...)
		sort.SliceStable(subs, func(i, j int) bool {
			return strings.ToUpper(subs[i].Name) < strings.ToUpper(subs[j].Name)
		})
		offs := make([]uint32, len(subs))
		for i, s := range subs {
			offs[i] = w.writeKey(s, off, false)
			maxSub = max(maxSub, uint32(len(s.Name)*2))
		}
		subOff := w.writeSubkeyList(subs, offs)
		le.PutUint32(w.payload(off)[28:], subOff)
	}
	q := w.payload(off)
	le.PutUint32(q[52:], maxSub)
	le.PutUint32(q[60:], maxVal)
	le.PutUint32(q[64:], maxData)
	return off
}

func (w *writer) writeSubkeyList(subs []*Key, offs []uint32) uint32 {
	chunk := w.opt.RIChunk
	if chunk <= 0 || len(offs) <= chunk {
		return w.writeLeaf(subs, offs)
	}
	var leaves []uint32
	for i := 0; i < len(offs); i += chunk {
		j := min(i+chunk, len(offs))
		leaves = append(leaves, w.writeLeaf(subs[i:j], offs[i:j]))
	}
	p := make([]byte, 4+len(leaves)*4)
	copy(p, "ri")
	binary.LittleEndian.PutUint16(p[2:], uint16(len(leaves)))
	for i, o := range leaves {
		binary.LittleEndian.PutUint32(p[4+i*4:], o)
	}
	return w.alloc(p)
}

func (w *writer) writeLeaf(subs []*Key, offs []uint32) uint32 {
	le := binary.LittleEndian
	kind := w.opt.ListKind
	if kind == "li" {
		p := make([]byte, 4+len(offs)*4)
		copy(p, "li")
		le.PutUint16(p[2:], uint16(len(offs)))
		for i, o := range offs {
			le.PutUint32(p[4+i*4:], o)
		}
		return w.alloc(p)
	}
	p := make([]byte, 4+len(offs)*8)
	copy(p, kind)
	le.PutUint16(p[2:], uint16(len(offs)))
	for i, o := range offs {
		le.PutUint32(p[4+i*8:], o)
		if kind == "lh" {
			le.PutUint32(p[8+i*8:], nameHash(subs[i].Name))
		} else { // lf: first four characters as hint
			var hint [4]byte
			copy(hint[:], subs[i].Name)
			copy(p[8+i*8:], hint[:])
		}
	}
	return w.alloc(p)
}

func (w *writer) writeValue(v Value) uint32 {
	le := binary.LittleEndian
	name, compressed := encodeName(v.Name)
	p := make([]byte, 20+len(name))
	copy(p, "vk")
	le.PutUint16(p[2:], uint16(len(name)))
	le.PutUint32(p[12:], v.Type)
	if compressed && len(name) > 0 {
		le.PutUint16(p[16:], 0x0001)
	}
	copy(p[20:], name)
	n := len(v.Data)
	switch {
	case n <= 4:
		le.PutUint32(p[4:], uint32(n)|0x80000000)
		copy(p[8:12], v.Data)
	case n > hive.BigDataSegment && w.opt.Minor >= 4:
		le.PutUint32(p[4:], uint32(n))
		le.PutUint32(p[8:], w.writeBigData(v.Data))
	default:
		le.PutUint32(p[4:], uint32(n))
		le.PutUint32(p[8:], w.alloc(v.Data))
	}
	return w.alloc(p)
}

func (w *writer) writeBigData(d []byte) uint32 {
	le := binary.LittleEndian
	var segs []uint32
	for i := 0; i < len(d); i += hive.BigDataSegment {
		j := min(i+hive.BigDataSegment, len(d))
		segs = append(segs, w.alloc(d[i:j]))
	}
	lst := make([]byte, len(segs)*4)
	for i, o := range segs {
		le.PutUint32(lst[i*4:], o)
	}
	listOff := w.alloc(lst)
	p := make([]byte, 8)
	copy(p, "db")
	le.PutUint16(p[2:], uint16(len(segs)))
	le.PutUint32(p[4:], listOff)
	return w.alloc(p)
}
