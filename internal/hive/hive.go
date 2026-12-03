// SPDX-License-Identifier: MIT

// Package hive reads Windows registry hive files ("regf" format) offline,
// as written by "reg save" or RegSaveKeyEx. It is read-only, needs no Windows
// API and works on any platform, so the diff can be tested on Linux.
//
// Format reference: the regf layout is documented publicly, e.g. in
// Maxim Suhanov's "Windows registry file format specification".
package hive

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"
	"unicode/utf16"
)

const (
	baseBlockSize = 0x1000
	// BigDataSegment is the largest chunk a "db" record stores per segment.
	BigDataSegment = 16344
	maxListDepth   = 8
)

// Registry value types.
const (
	RegNone             uint32 = 0
	RegSZ               uint32 = 1
	RegExpandSZ         uint32 = 2
	RegBinary           uint32 = 3
	RegDWORD            uint32 = 4
	RegDWORDBigEndian   uint32 = 5
	RegLink             uint32 = 6
	RegMultiSZ          uint32 = 7
	RegResourceList     uint32 = 8
	RegFullResourceDesc uint32 = 9
	RegResourceReqList  uint32 = 10
	RegQWORD            uint32 = 11
)

// ErrFormat is wrapped by every error caused by malformed hive data.
var ErrFormat = errors.New("hive: malformed data")

// Hive is a parsed hive file kept fully in memory. Keys and values reference
// the underlying buffer, so a Hive must stay alive while they are used.
type Hive struct {
	data       []byte
	bins       []byte
	root       uint32
	Major      uint32
	Minor      uint32
	ChecksumOK bool
	// Dirty is true when the two sequence numbers differ, i.e. the hive was
	// copied while a write was in progress. "reg save" output is never dirty.
	Dirty bool
}

// Key is one registry key (an "nk" record).
type Key struct {
	h *Hive
	// Offset is the cell offset of the key record, unique within the hive.
	Offset    uint32
	Name      string
	LastWrite time.Time
	nSub      uint32
	subList   uint32
	nVal      uint32
	valList   uint32
}

// Value is one registry value (a "vk" record). Name is "" for the default value.
type Value struct {
	Name string
	Type uint32
	Data []byte
}

// Open reads and parses a hive file.
func Open(path string) (*Hive, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	h, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return h, nil
}

func formatErr(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrFormat}, a...)...)
}

// Parse parses a hive from memory. The slice is not copied.
func Parse(b []byte) (*Hive, error) {
	if len(b) < baseBlockSize+0x20 {
		return nil, formatErr("file too short (%d bytes)", len(b))
	}
	if string(b[0:4]) != "regf" {
		return nil, formatErr("missing regf signature")
	}
	le := binary.LittleEndian
	h := &Hive{
		data:  b,
		Major: le.Uint32(b[20:]),
		Minor: le.Uint32(b[24:]),
		root:  le.Uint32(b[36:]),
		Dirty: le.Uint32(b[4:]) != le.Uint32(b[8:]),
	}
	if h.Major != 1 {
		return nil, formatErr("unsupported major version %d", h.Major)
	}
	binsSize := uint64(le.Uint32(b[40:]))
	end := uint64(baseBlockSize) + binsSize
	if binsSize == 0 || end > uint64(len(b)) {
		// Some tools write a wrong size; fall back to the file length.
		end = uint64(len(b))
	}
	h.bins = b[baseBlockSize:end]
	h.ChecksumOK = Checksum(b[:0x1FC]) == le.Uint32(b[0x1FC:])
	if string(h.bins[0:4]) != "hbin" {
		return nil, formatErr("missing first hbin")
	}
	if _, err := h.key(h.root); err != nil {
		return nil, fmt.Errorf("root key: %w", err)
	}
	return h, nil
}

// Checksum computes the base block checksum over the first 508 bytes.
func Checksum(b []byte) uint32 {
	var x uint32
	for i := 0; i+4 <= 0x1FC && i+4 <= len(b); i += 4 {
		x ^= binary.LittleEndian.Uint32(b[i:])
	}
	switch x {
	case 0xFFFFFFFF:
		return 0xFFFFFFFE
	case 0:
		return 1
	}
	return x
}

// cell returns the payload of the cell at the hbin-relative offset.
func (h *Hive) cell(off uint32) ([]byte, error) {
	if off == 0xFFFFFFFF || uint64(off)+4 > uint64(len(h.bins)) {
		return nil, formatErr("cell offset 0x%x out of range", off)
	}
	size := int32(binary.LittleEndian.Uint32(h.bins[off:]))
	if size < 0 {
		size = -size
	}
	if size < 8 || uint64(off)+uint64(size) > uint64(len(h.bins)) {
		return nil, formatErr("cell 0x%x has bad size %d", off, size)
	}
	return h.bins[off+4 : off+uint32(size)], nil
}

// Root returns the root key.
func (h *Hive) Root() *Key {
	k, _ := h.key(h.root) // validated in Parse
	return k
}

func (h *Hive) key(off uint32) (*Key, error) {
	c, err := h.cell(off)
	if err != nil {
		return nil, err
	}
	if len(c) < 76 || string(c[0:2]) != "nk" {
		return nil, formatErr("cell 0x%x is not a key", off)
	}
	le := binary.LittleEndian
	flags := le.Uint16(c[2:])
	nameLen := int(le.Uint16(c[72:]))
	if 76+nameLen > len(c) {
		return nil, formatErr("key 0x%x name exceeds cell", off)
	}
	return &Key{
		h:         h,
		Offset:    off,
		Name:      decodeName(c[76:76+nameLen], flags&0x0020 != 0),
		LastWrite: FiletimeToTime(le.Uint64(c[4:])),
		nSub:      le.Uint32(c[20:]),
		subList:   le.Uint32(c[28:]),
		nVal:      le.Uint32(c[36:]),
		valList:   le.Uint32(c[40:]),
	}, nil
}

// SubkeyCount returns the number of stable subkeys as stored in the key.
func (k *Key) SubkeyCount() int { return int(k.nSub) }

// Subkeys returns the subkeys in on-disk order.
func (k *Key) Subkeys() ([]*Key, error) {
	if k.nSub == 0 {
		return nil, nil
	}
	// Cap the preallocation: a corrupt count must not allocate gigabytes.
	offs := make([]uint32, 0, min(k.nSub, uint32(len(k.h.bins)/8)))
	offs, err := k.h.collectList(k.subList, offs, 0, int(k.nSub))
	if err != nil {
		return nil, fmt.Errorf("subkeys of %q: %w", k.Name, err)
	}
	if uint32(len(offs)) != k.nSub {
		return nil, formatErr("key %q: %d subkeys listed, %d expected", k.Name, len(offs), k.nSub)
	}
	out := make([]*Key, 0, len(offs))
	for _, o := range offs {
		sk, err := k.h.key(o)
		if err != nil {
			return nil, err
		}
		out = append(out, sk)
	}
	return out, nil
}

// collectList gathers key offsets; limit stops corrupt "ri" lists that repeat
// the same leaf list from producing billions of entries.
func (h *Hive) collectList(off uint32, out []uint32, depth, limit int) ([]uint32, error) {
	if depth > maxListDepth {
		return nil, formatErr("subkey list nested too deep at 0x%x", off)
	}
	c, err := h.cell(off)
	if err != nil {
		return nil, err
	}
	if len(c) < 4 {
		return nil, formatErr("list 0x%x too short", off)
	}
	le := binary.LittleEndian
	n := int(le.Uint16(c[2:]))
	if len(out)+n > limit && string(c[0:2]) != "ri" {
		return nil, formatErr("subkey list 0x%x holds more keys than its parent counts", off)
	}
	switch sig := string(c[0:2]); sig {
	case "lf", "lh":
		if 4+n*8 > len(c) {
			return nil, formatErr("%s list 0x%x exceeds cell", sig, off)
		}
		for i := 0; i < n; i++ {
			out = append(out, le.Uint32(c[4+i*8:]))
		}
	case "li":
		if 4+n*4 > len(c) {
			return nil, formatErr("li list 0x%x exceeds cell", off)
		}
		for i := 0; i < n; i++ {
			out = append(out, le.Uint32(c[4+i*4:]))
		}
	case "ri":
		if 4+n*4 > len(c) {
			return nil, formatErr("ri list 0x%x exceeds cell", off)
		}
		for i := 0; i < n; i++ {
			if out, err = h.collectList(le.Uint32(c[4+i*4:]), out, depth+1, limit); err != nil {
				return nil, err
			}
		}
	default:
		return nil, formatErr("unknown subkey list %q at 0x%x", sig, off)
	}
	return out, nil
}

// Values returns the values of the key in on-disk order.
func (k *Key) Values() ([]Value, error) {
	if k.nVal == 0 {
		return nil, nil
	}
	c, err := k.h.cell(k.valList)
	if err != nil {
		return nil, fmt.Errorf("values of %q: %w", k.Name, err)
	}
	if uint64(k.nVal)*4 > uint64(len(c)) {
		return nil, formatErr("key %q value list exceeds cell", k.Name)
	}
	out := make([]Value, 0, k.nVal)
	for i := uint32(0); i < k.nVal; i++ {
		v, err := k.h.value(binary.LittleEndian.Uint32(c[i*4:]))
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", k.Name, err)
		}
		out = append(out, v)
	}
	return out, nil
}

func (h *Hive) value(off uint32) (Value, error) {
	c, err := h.cell(off)
	if err != nil {
		return Value{}, err
	}
	if len(c) < 20 || string(c[0:2]) != "vk" {
		return Value{}, formatErr("cell 0x%x is not a value", off)
	}
	le := binary.LittleEndian
	nameLen := int(le.Uint16(c[2:]))
	if 20+nameLen > len(c) {
		return Value{}, formatErr("value 0x%x name exceeds cell", off)
	}
	v := Value{
		Name: decodeName(c[20:20+nameLen], le.Uint16(c[16:])&0x0001 != 0),
		Type: le.Uint32(c[12:]),
	}
	size := le.Uint32(c[4:])
	dataOff := le.Uint32(c[8:])
	switch {
	case size&0x80000000 != 0: // stored inline in the offset field
		n := size & 0x7FFFFFFF
		if n > 4 {
			return Value{}, formatErr("value %q inline size %d", v.Name, n)
		}
		v.Data = c[8 : 8+n]
	case size == 0:
		v.Data = []byte{}
	default:
		d, err := h.cell(dataOff)
		if err != nil {
			return Value{}, fmt.Errorf("value %q data: %w", v.Name, err)
		}
		if size > BigDataSegment && h.Minor >= 4 && len(d) >= 8 && string(d[0:2]) == "db" {
			if v.Data, err = h.bigData(d, size); err != nil {
				return Value{}, fmt.Errorf("value %q: %w", v.Name, err)
			}
		} else {
			if uint64(size) > uint64(len(d)) {
				return Value{}, formatErr("value %q data size %d exceeds cell", v.Name, size)
			}
			v.Data = d[:size]
		}
	}
	return v, nil
}

func (h *Hive) bigData(db []byte, size uint32) ([]byte, error) {
	le := binary.LittleEndian
	n := int(le.Uint16(db[2:]))
	list, err := h.cell(le.Uint32(db[4:]))
	if err != nil {
		return nil, err
	}
	if n*4 > len(list) {
		return nil, formatErr("big data segment list too short")
	}
	if uint64(size) > uint64(n)*BigDataSegment || uint64(size) > uint64(len(h.bins)) {
		return nil, formatErr("big data size %d exceeds %d segments", size, n)
	}
	out := make([]byte, 0, size)
	for i := 0; i < n && uint32(len(out)) < size; i++ {
		seg, err := h.cell(le.Uint32(list[i*4:]))
		if err != nil {
			return nil, err
		}
		take := min(len(seg), BigDataSegment, int(size)-len(out))
		out = append(out, seg[:take]...)
	}
	if uint32(len(out)) != size {
		return nil, formatErr("big data has %d of %d bytes", len(out), size)
	}
	return out, nil
}

func decodeName(b []byte, compressed bool) string {
	if compressed { // Latin-1
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		return string(r)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

// FiletimeToTime converts a Windows FILETIME (100 ns since 1601) to UTC.
func FiletimeToTime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000 // 1601-01-01 to 1970-01-01 in 100 ns
	return time.Unix(0, 0).UTC().Add(time.Duration(int64(ft)-epochDiff) * 100)
}

// TimeToFiletime converts a time to a Windows FILETIME.
func TimeToFiletime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.UnixNano()/100 + 116444736000000000)
}

// MaxDepth is the deepest key nesting Windows allows.
const MaxDepth = 512

// Guard detects corrupt hives whose subkey or value lists are shared or form
// cycles, which would otherwise make a tree walk explode or never end.
type Guard struct {
	keys, valueLists map[uint32]struct{}
}

// NewGuard returns an empty Guard.
func NewGuard() *Guard {
	return &Guard{keys: map[uint32]struct{}{}, valueLists: map[uint32]struct{}{}}
}

// Enter records k; it returns an error if k (or its value list) was already
// visited or k is nested deeper than Windows allows.
func (g *Guard) Enter(k *Key, depth int) error {
	if depth > MaxDepth {
		return formatErr("key %q nested deeper than %d", k.Name, MaxDepth)
	}
	if _, seen := g.keys[k.Offset]; seen {
		return formatErr("key %q (0x%x) reached twice: subkey lists form a cycle", k.Name, k.Offset)
	}
	g.keys[k.Offset] = struct{}{}
	if k.nVal > 0 {
		if _, seen := g.valueLists[k.valList]; seen {
			return formatErr("key %q shares its value list 0x%x with another key", k.Name, k.valList)
		}
		g.valueLists[k.valList] = struct{}{}
	}
	return nil
}

// Walk calls fn for every key in depth-first order with its path relative to
// the root ("" for the root). Each record is visited at most once.
func (h *Hive) Walk(fn func(path string, k *Key) error) error {
	g := NewGuard()
	var walk func(path string, k *Key, depth int) error
	walk = func(path string, k *Key, depth int) error {
		if err := g.Enter(k, depth); err != nil {
			return err
		}
		if err := fn(path, k); err != nil {
			return err
		}
		subs, err := k.Subkeys()
		if err != nil {
			return err
		}
		for _, s := range subs {
			p := s.Name
			if path != "" {
				p = path + `\` + s.Name
			}
			if err := walk(p, s, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk("", h.Root(), 0)
}
