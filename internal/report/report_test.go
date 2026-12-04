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

func TestHTMLWriters(t *testing.T) {
	kept, filtered := scenario(t)
	r := New("test", Session{ID: "s1"}, nil, kept, filtered)
	var html bytes.Buffer
	if err := r.WriteHTML(&html); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html.String(), "Registry event log") || strings.Contains(html.String(), `class="by"`) {
		t.Error("registry log shown without a log")
	}

	for i := range r.Changes {
		c := &r.Changes[i]
		switch {
		case c.Kind == hivediff.KeyAdded && strings.HasSuffix(c.Key, `\Contoso\Widget`):
			c.Writers = []Writer{{PID: 4120, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`, Count: 1}}
		case c.Value != nil && *c.Value == "core.dll" || c.Value != nil && strings.HasSuffix(*c.Value, `core.dll`):
			c.Writers = []Writer{{PID: 4120, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`, Count: 2, Partial: true},
				{PID: 5040, Image: `C:\Windows\System32\msiexec.exe`, Count: 1}}
		}
	}
	v := "Cache"
	r.RegistryLog = &RegistryLog{Events: 2233, WatchedEvents: 91, Writes: 7, Attributed: 5, EventsLost: 3,
		Unmatched: []Write{{PID: 4120, Op: "set_value", Key: `HKU\S-1\Software\Contoso`, Value: &v}, {PID: 4120, Op: "delete_key", Partial: true}}}
	html.Reset()
	if err := r.WriteHTML(&html); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`by <b title="C:\Users\ops\Downloads\WidgetSetup.exe">WidgetSetup.exe (4120)</b>`,
		`<i title="matched by the end of the key path only">~</i><b title="C:\Users\ops\Downloads\WidgetSetup.exe">WidgetSetup.exe (4120) ×2</b>, <b title="C:\Windows\System32\msiexec.exe">msiexec.exe (5040)</b>`,
		"Registry event log", `data-l="Events">2233</td>`, "3 events, 0 buffers", "Writes without a listed change (2)",
		`<td data-l="Key"><code>HKU\S-1\Software\Contoso</code></td><td data-l="Value"><code>Cache</code></td>`,
		// no value: the empty cell is hidden on phones
		`<td data-l="Key"><code>~ (unknown)</code></td><td class="none" data-l="Value">`,
	} {
		if !strings.Contains(html.String(), want) {
			t.Errorf("HTML misses %q", want)
		}
	}
}

func TestHTMLChangeCells(t *testing.T) {
	name, other := "Path", "Mode"
	r := &Report{Schema: Schema, Changes: []Change{
		{Kind: hivediff.ValueChanged, Key: `HKLM\SOFTWARE\Contoso`, Value: &name,
			Old: &Data{Type: "REG_SZ"}, New: &Data{Type: "REG_SZ", Display: `C:\Contoso`}},
		{Kind: hivediff.ValueAdded, Key: `HKLM\SOFTWARE\Contoso`, Value: &other,
			New: &Data{Type: "REG_DWORD", Display: "0x00000001 (1)"}},
	}}
	var buf bytes.Buffer
	if err := r.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, want := range []string{
		// an empty string is still a value: shown, and kept on phones
		`<td class="v o" data-l="Old"><span class="muted">(empty)</span></td><td class="v w" data-l="New">C:\Contoso</td>`,
		// a missing side is hidden on phones
		`<td class="v o none" data-l="Old"></td><td class="v w" data-l="New">0x00000001 (1)</td>`,
		`<tr class="hd">`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML misses %q", want)
		}
	}
	for _, rule := range []string{"table.chg tr.hd{display:none}", "table.stack tr.hd{display:none}"} {
		if !strings.Contains(html, rule) {
			t.Errorf("phone layout CSS misses %q", rule)
		}
	}
}

func TestHTMLProcessCells(t *testing.T) {
	r := &Report{Schema: Schema, Session: Session{ID: "s1", Processes: []Process{
		{PID: 4120, ParentPID: 3312, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`, CommandLine: `"WidgetSetup.exe" /S`, Joined: "rule setup-exe"},
		{PID: 4188, ParentPID: 4120, Image: `C:\Windows\System32\reg.exe`, Joined: "child of 4120"},
	}}}
	var buf bytes.Buffer
	if err := r.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, want := range []string{
		`<table class="proc stack"><tr class="hd"><th>PID</th>`,
		`<td data-l="Command line"><code>&#34;WidgetSetup.exe&#34; /S</code></td>`,
		// short-lived processes may have no command line: hidden on phones
		`<td class="none" data-l="Command line"><code></code></td>`,
		`<td class="s" data-l="Joined">child of 4120</td>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML misses %q", want)
		}
	}
}
