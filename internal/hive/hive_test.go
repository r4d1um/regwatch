// SPDX-License-Identifier: MIT

package hive_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/hive"
	"github.com/r4d1um/regwatch/internal/hive/hivetest"
)

func sampleTree() *hivetest.Key {
	big := bytes.Repeat([]byte("0123456789abcdef"), 2500) // 40000 bytes -> "db" record
	many := hivetest.K("Many")
	for i := 0; i < 300; i++ {
		many.Subkeys = append(many.Subkeys, hivetest.K(fmt.Sprintf("Item%03d", i), hivetest.DWORD("Index", uint32(i))))
	}
	root := hivetest.K("ROOT",
		hivetest.K("Contoso",
			hivetest.K("Widget",
				hivetest.SZ("", "default value"),
				hivetest.SZ("InstallDir", `C:\Program Files\Contoso\Widget`),
				hivetest.ExpandSZ("LogDir", `%ProgramData%\Contoso`),
				hivetest.DWORD("Enabled", 1),
				hivetest.QWORD("Size", 1<<40),
				hivetest.Multi("Plugins", "alpha", "beta"),
				hivetest.Binary("Tiny", []byte{1, 2, 3}),
				hivetest.Binary("Blob", big),
				hivetest.SZ("Grüße", "latin-1 name"),
				hivetest.SZ("名前", "utf-16 name"),
			),
		),
		hivetest.K("日本語キー", hivetest.DWORD("x", 7)),
		many,
	)
	root.Find(`Contoso\Widget`).LastWrite = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	return root
}

// dump renders a hive as sorted text lines, the same way for the spec and the parse.
func dumpHive(t *testing.T, k *hive.Key, path string, out *[]string) {
	t.Helper()
	vals, err := k.Values()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vals {
		*out = append(*out, fmt.Sprintf("%s|%s|%d|%x", path, v.Name, v.Type, v.Data))
	}
	subs, err := k.Subkeys()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range subs {
		dumpHive(t, s, path+`\`+s.Name, out)
	}
}

func dumpSpec(k *hivetest.Key, path string, out *[]string) {
	for _, v := range k.Values {
		*out = append(*out, fmt.Sprintf("%s|%s|%d|%x", path, v.Name, v.Type, v.Data))
	}
	for _, s := range k.Subkeys {
		dumpSpec(s, path+`\`+s.Name, out)
	}
}

func sorted(s []string) string {
	c := append([]string(nil), s...)
	for i := range c { // simple insertion sort keeps the test free of extra imports
		for j := i; j > 0 && c[j] < c[j-1]; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
	return strings.Join(c, "\n")
}

func TestRoundTripAllListKinds(t *testing.T) {
	cases := map[string]hivetest.Options{
		"lh":       {},
		"lf":       {ListKind: "lf"},
		"li":       {ListKind: "li"},
		"ri-of-lh": {RIChunk: 64},
		"ri-of-li": {RIChunk: 50, ListKind: "li"},
		"minor3":   {Minor: 3}, // no big data records before 1.4
	}
	spec := sampleTree()
	var want []string
	dumpSpec(spec, "", &want)
	for name, opt := range cases {
		t.Run(name, func(t *testing.T) {
			h, err := hive.Parse(hivetest.Write(spec, opt))
			if err != nil {
				t.Fatal(err)
			}
			if !h.ChecksumOK || h.Dirty {
				t.Fatalf("checksum ok=%v dirty=%v", h.ChecksumOK, h.Dirty)
			}
			if h.Root().Name != "ROOT" {
				t.Fatalf("root name %q", h.Root().Name)
			}
			var got []string
			dumpHive(t, h.Root(), "", &got)
			if sorted(got) != sorted(want) {
				t.Fatalf("content differs:\n got %d lines\nwant %d lines", len(got), len(want))
			}
		})
	}
}

func TestLastWriteAndNames(t *testing.T) {
	h, err := hive.Parse(hivetest.Write(sampleTree(), hivetest.Options{}))
	if err != nil {
		t.Fatal(err)
	}
	subs, _ := h.Root().Subkeys()
	var names []string
	for _, s := range subs {
		names = append(names, s.Name)
	}
	if got := strings.Join(names, ","); got != "Contoso,Many,日本語キー" {
		t.Fatalf("subkeys %s", got)
	}
	w, _ := subs[0].Subkeys()
	if want := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC); !w[0].LastWrite.Equal(want) {
		t.Fatalf("last write %v", w[0].LastWrite)
	}
}

func TestMalformedInputIsAnError(t *testing.T) {
	good := hivetest.Write(sampleTree(), hivetest.Options{})
	cases := map[string]func([]byte) []byte{
		"short":         func(b []byte) []byte { return b[:100] },
		"bad signature": func(b []byte) []byte { copy(b, "regX"); return b },
		"bad major":     func(b []byte) []byte { binary.LittleEndian.PutUint32(b[20:], 2); return b },
		"root offset":   func(b []byte) []byte { binary.LittleEndian.PutUint32(b[36:], 0x7FFFFFF0); return b },
		"no hbin":       func(b []byte) []byte { copy(b[0x1000:], "xxxx"); return b },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := hive.Parse(mut(append([]byte(nil), good...)))
			if !errors.Is(err, hive.ErrFormat) {
				t.Fatalf("want ErrFormat, got %v", err)
			}
		})
	}
}

func TestDirtyAndChecksumFlags(t *testing.T) {
	b := hivetest.Write(sampleTree(), hivetest.Options{})
	binary.LittleEndian.PutUint32(b[8:], 2) // sequence numbers differ
	h, err := hive.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !h.Dirty || h.ChecksumOK {
		t.Fatalf("dirty=%v checksumOK=%v", h.Dirty, h.ChecksumOK)
	}
}

func TestDecodeHelpers(t *testing.T) {
	if s, ok := hive.DecodeString(hive.EncodeString("abc")); !ok || s != "abc" {
		t.Fatalf("%q %v", s, ok)
	}
	if _, ok := hive.DecodeString([]byte{'a', 0}); ok {
		t.Fatal("missing terminator must not be clean")
	}
	if _, ok := hive.DecodeString(append(hive.EncodeString("a"), hive.EncodeString("b")...)); ok {
		t.Fatal("embedded NUL must not be clean")
	}
	if got := hive.DecodeMulti(hive.EncodeMulti([]string{"x", "yz"})); strings.Join(got, ",") != "x,yz" {
		t.Fatalf("%v", got)
	}
	if got := hive.Display(hive.RegDWORD, hive.EncodeDWORD(10), 0); got != "0x0000000a (10)" {
		t.Fatal(got)
	}
	if got := hive.Display(hive.RegBinary, []byte{1, 2, 3, 4}, 2); got != "01 02 ... (4 bytes)" {
		t.Fatal(got)
	}
	ft := hive.TimeToFiletime(hivetest.DefaultTime)
	if !hive.FiletimeToTime(ft).Equal(hivetest.DefaultTime) {
		t.Fatal("filetime round trip")
	}
}

// FuzzParse makes sure corrupt hives give errors, never panics or hangs.
func FuzzParse(f *testing.F) {
	f.Add(hivetest.Write(hivetest.K("R", hivetest.K("A", hivetest.SZ("v", "x"))), hivetest.Options{}))
	small := hivetest.K("R", hivetest.K("a"), hivetest.K("b", hivetest.DWORD("d", 1)), hivetest.K("c"), hivetest.K("d", hivetest.Binary("bin", make([]byte, 40))))
	f.Add(hivetest.Write(small, hivetest.Options{RIChunk: 2}))
	f.Add(hivetest.Write(small, hivetest.Options{ListKind: "lf"}))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := hive.Parse(b)
		if err != nil {
			return
		}
		_ = h.Walk(func(string, *hive.Key) error { return nil })
		_ = h.Walk(func(_ string, k *hive.Key) error { _, err := k.Values(); return err })
	})
}

func TestWalkDetectsCycles(t *testing.T) {
	b := hivetest.Write(hivetest.K("R", hivetest.K("A", hivetest.K("B"))), hivetest.Options{ListKind: "li"})
	h, err := hive.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	// Point B's subkey list at A's list (which contains B): a cycle.
	a, _ := h.Root().Subkeys()
	bk, _ := a[0].Subkeys()
	aCell := 0x1000 + int(a[0].Offset) + 4
	bCell := 0x1000 + int(bk[0].Offset) + 4
	copy(b[bCell+20:bCell+24], []byte{1, 0, 0, 0})
	copy(b[bCell+28:bCell+32], b[aCell+28:aCell+32])
	h, _ = hive.Parse(b)
	var paths []string
	err = h.Walk(func(p string, _ *hive.Key) error { paths = append(paths, p); return nil })
	if !errors.Is(err, hive.ErrFormat) || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("want cycle error, got %v (paths %v)", err, paths)
	}
}

// TestRandomCorruption flips random bytes in sample hives (deterministic seed)
// and checks that parsing and walking never panics or hangs.
func TestRandomCorruption(t *testing.T) {
	small := hivetest.K("R", hivetest.K("a"), hivetest.K("b", hivetest.DWORD("d", 1)), hivetest.K("c"),
		hivetest.K("d", hivetest.Binary("bin", make([]byte, 40)), hivetest.Binary("big", make([]byte, 20000))))
	seeds := [][]byte{
		hivetest.Write(small, hivetest.Options{RIChunk: 2}),
		hivetest.Write(small, hivetest.Options{ListKind: "lf"}),
		hivetest.Write(small, hivetest.Options{ListKind: "li"}),
	}
	r := rand.New(rand.NewSource(1))
	n := 30000
	if testing.Short() {
		n = 3000
	}
	deadline := time.Now().Add(time.Minute)
	for i := 0; i < n; i++ {
		seed := seeds[i%len(seeds)]
		b := append([]byte(nil), seed...)
		for j := 0; j < 1+r.Intn(6); j++ {
			pos := 0x1000 + r.Intn(len(b)-0x1000)
			if r.Intn(8) == 0 {
				pos = r.Intn(0x200)
			}
			b[pos] = byte(r.Intn(256))
		}
		if r.Intn(10) == 0 {
			b = b[:r.Intn(len(b))]
		}
		if h, err := hive.Parse(b); err == nil {
			_ = h.Walk(func(_ string, k *hive.Key) error { _, err := k.Values(); return err })
		}
		if time.Now().After(deadline) {
			t.Fatalf("too slow: %d inputs in a minute", i)
		}
	}
}

func TestRootIsFirstCell(t *testing.T) {
	b := hivetest.Write(sampleTree(), hivetest.Options{})
	if root := binary.LittleEndian.Uint32(b[36:]); root != 0x20 {
		t.Fatalf("root key at 0x%x, want 0x20 (first cell after the hbin header)", root)
	}
}
