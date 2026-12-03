// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r4d1um/regwatch/internal/hive/hivetest"
	"github.com/r4d1um/regwatch/internal/report"
)

func writeScenario(t *testing.T) (dir string, pairs []string) {
	t.Helper()
	dir = t.TempDir()
	for _, p := range hivetest.InstallScenario() {
		b := filepath.Join(dir, "before-"+p.File)
		a := filepath.Join(dir, "after-"+p.File)
		if err := os.WriteFile(b, hivetest.Write(p.Before, hivetest.Options{}), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(a, hivetest.Write(p.After, hivetest.Options{RIChunk: 2}), 0o644); err != nil {
			t.Fatal(err)
		}
		pairs = append(pairs, p.Mount+"="+b+","+a)
	}
	return dir, pairs
}

func TestDiffEndToEnd(t *testing.T) {
	dir, pairs := writeScenario(t)
	out := filepath.Join(dir, "out")
	var stdout, stderr bytes.Buffer
	if code := run(append([]string{"diff", "-out", out}, pairs...), &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "keys added") {
		t.Fatalf("summary missing: %s", stdout.String())
	}
	var r report.Report
	b, err := os.ReadFile(filepath.Join(out, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.Summary.KeysAdded == 0 || r.Filtered == 0 || len(r.Hives) != 3 {
		t.Fatalf("unexpected report: %+v filtered=%d", r.Summary, r.Filtered)
	}
	for _, f := range []string{"report.html", "undo.reg"} {
		if st, err := os.Stat(filepath.Join(out, f)); err != nil || st.Size() == 0 {
			t.Fatalf("%s: %v", f, err)
		}
	}
	left, _ := filepath.Glob(filepath.Join(out, ".*.tmp"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestDiffWithoutNoiseFilterKeepsEverything(t *testing.T) {
	dir, pairs := writeScenario(t)
	var stdout, stderr bytes.Buffer
	if code := run(append([]string{"diff", "-no-noise", "-out", filepath.Join(dir, "o")}, pairs...), &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	if !strings.Contains(stdout.String(), "     0 filtered as noise") {
		t.Fatal(stdout.String())
	}
}

func TestUsageErrors(t *testing.T) {
	cases := map[string][]string{
		"no command":   {},
		"unknown":      {"frobnicate"},
		"no pairs":     {"diff"},
		"bad pair":     {"diff", "HKLM=only-one-file"},
		"dump no file": {"dump"},
	}
	for name, args := range cases {
		var o, e bytes.Buffer
		if code := run(args, &o, &e); code != 2 {
			t.Errorf("%s: exit %d, want 2 (%s)", name, code, e.String())
		}
	}
	var o, e bytes.Buffer
	if code := run([]string{"diff", "HKLM=missing1,missing2"}, &o, &e); code != 1 {
		t.Errorf("missing files: exit %d, want 1", code)
	}
}

func TestDumpAndNoiseDefaults(t *testing.T) {
	dir, _ := writeScenario(t)
	var o, e bytes.Buffer
	if code := run([]string{"dump", "-mount", `HKLM\SYSTEM`, filepath.Join(dir, "after-SYSTEM.hiv")}, &o, &e); code != 0 {
		t.Fatal(e.String())
	}
	if !strings.Contains(o.String(), `[HKLM\SYSTEM\ControlSet001\Services\ContosoWidgetSvc]`) ||
		!strings.Contains(o.String(), "ImagePath  REG_EXPAND_SZ") {
		t.Fatal(o.String())
	}
	o.Reset()
	if code := run([]string{"noise-defaults"}, &o, &e); code != 0 || !strings.Contains(o.String(), `"bam-usage"`) {
		t.Fatal(o.String())
	}
}
