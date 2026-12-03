// SPDX-License-Identifier: MIT

package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r4d1um/regwatch/internal/hive"
	"github.com/r4d1um/regwatch/internal/hive/hivetest"
	"github.com/r4d1um/regwatch/internal/hivediff"
	"github.com/r4d1um/regwatch/internal/noise"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

func scenario(t *testing.T) (kept, filtered []hivediff.Change) {
	t.Helper()
	f, err := noise.New(noise.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range hivetest.InstallScenario() {
		b, _ := hive.Parse(hivetest.Write(p.Before, hivetest.Options{}))
		a, _ := hive.Parse(hivetest.Write(p.After, hivetest.Options{}))
		cs, err := hivediff.Diff(b, a, p.Mount)
		if err != nil {
			t.Fatal(err)
		}
		k, n := f.Split(cs)
		kept, filtered = append(kept, k...), append(filtered, n...)
	}
	return kept, filtered
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden file; run go test ./internal/report -update and review the diff", name)
	}
}

func TestUndoGolden(t *testing.T) {
	kept, filtered := scenario(t)
	if len(filtered) == 0 {
		t.Fatal("scenario noise was not filtered")
	}
	text := UndoText(kept)
	golden(t, "scenario-undo.reg.txt", []byte(strings.ReplaceAll(text, "\r\n", "\n")))
	for _, n := range filtered {
		if strings.Contains(text, n.Key+"]") {
			t.Errorf("undo touches filtered key %s", n.Key)
		}
	}
}

func TestUndoFileEncoding(t *testing.T) {
	b := UndoFile(nil)
	if b[0] != 0xFF || b[1] != 0xFE || b[2] != 'W' || b[3] != 0 {
		t.Fatalf("want UTF-16LE BOM, got % x", b[:4])
	}
}

func TestRegData(t *testing.T) {
	cases := []struct {
		v    hivediff.Value
		want string
	}{
		{hivediff.Value{Type: hive.RegSZ, Data: hive.EncodeString(`C:\a "b"`)}, `"C:\\a \"b\""`},
		{hivediff.Value{Type: hive.RegSZ, Data: []byte{'a', 0}}, `hex(1):61,00`}, // no terminator: keep bytes exact
		{hivediff.Value{Type: hive.RegDWORD, Data: hive.EncodeDWORD(0x1234)}, `dword:00001234`},
		{hivediff.Value{Type: hive.RegBinary, Data: []byte{0xde, 0xad}}, `hex:de,ad`},
		{hivediff.Value{Type: hive.RegQWORD, Data: hive.EncodeQWORD(1)}, `hex(b):01,00,00,00,00,00,00,00`},
		{hivediff.Value{Type: 0x20000, Data: []byte{1}}, `hex(20000):01`},
	}
	for _, c := range cases {
		if got := regData(&c.v); got != c.want {
			t.Errorf("%s: got %s want %s", hive.TypeName(c.v.Type), got, c.want)
		}
	}
	long := regData(&hivediff.Value{Type: hive.RegBinary, Data: make([]byte, 100)})
	for _, l := range strings.Split(long, "\r\n") {
		if len(l) > 80 {
			t.Fatalf("line too long: %d", len(l))
		}
	}
}

func TestJSONRoundTripRebuildsUndo(t *testing.T) {
	kept, filtered := scenario(t)
	r := New("test", Session{ID: "s1"}, nil, kept, filtered)
	var buf bytes.Buffer
	if err := r.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Schema != Schema || back.Summary != r.Summary || back.Filtered != len(filtered) {
		t.Fatalf("header changed: %+v", back.Summary)
	}
	if UndoText(back.DiffChanges()) != UndoText(kept) {
		t.Fatal("undo from JSON differs from undo from diff")
	}
}

func TestHTMLIsSelfContained(t *testing.T) {
	kept, filtered := scenario(t)
	r := New("test", Session{ID: "s1", Rule: "installer"}, []Hive{{Mount: `HKLM\SOFTWARE`}}, kept, filtered)
	var buf bytes.Buffer
	if err := r.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, bad := range []string{"http://", "https://", "<script", "<link"} {
		if strings.Contains(html, bad) {
			t.Errorf("HTML must not contain %q", bad)
		}
	}
	for _, want := range []string{"Contoso.Widget.Document", "ContosoWidgetSvc", "Filtered as noise", "rule: bam-usage"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML misses %q", want)
		}
	}
}
