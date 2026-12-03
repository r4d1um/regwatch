// SPDX-License-Identifier: MIT

package reports

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/hivediff"
	"github.com/r4d1um/regwatch/internal/report"
	"github.com/r4d1um/regwatch/internal/session"
)

var t0 = time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)

func write(t *testing.T, dir, id string, started time.Time) {
	t.Helper()
	r := report.New("test", report.Session{ID: id, Rule: "setup-exe", Started: started, Ended: started.Add(time.Minute),
		Processes: []report.Process{{PID: 1, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`}}},
		nil, []hivediff.Change{{Kind: hivediff.KeyAdded, Key: `HKLM\SOFTWARE\Contoso`}, {Kind: hivediff.ValueAdded, Key: `HKLM\SOFTWARE\Contoso`, ValueName: "Version"}}, nil)
	r.Warnings = []string{"session ended: tree exited"}
	if err := session.WriteReport(r, filepath.Join(dir, id)); err != nil {
		t.Fatal(err)
	}
}

func TestListAndPrune(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "20260504-090000-1", t0)
	write(t, dir, "20260410-090000-1", t0.AddDate(0, 0, -24))
	write(t, dir, "20260101-090000-1", t0.AddDate(0, -4, 0))
	os.MkdirAll(filepath.Join(dir, "20260504-100000-2"), 0o755) // still being written
	os.MkdirAll(filepath.Join(dir, "broken"), 0o755)
	os.WriteFile(filepath.Join(dir, "broken", "report.json"), []byte("{"), 0o644)
	os.WriteFile(filepath.Join(dir, "stray.txt"), nil, 0o644)

	list, bad, err := List(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].ID != "20260504-090000-1" || list[2].ID != "20260101-090000-1" {
		t.Fatalf("list = %+v", list)
	}
	if len(bad) != 1 || bad[0] != "broken" {
		t.Errorf("bad = %v", bad)
	}
	e := list[0]
	if e.Rule != "setup-exe" || e.Changes != 2 || e.Warnings != 1 || e.Summary.KeysAdded != 1 || e.Root == "" {
		t.Errorf("entry = %+v", e)
	}

	gone, err := Prune(dir, 30*24*time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != 1 || gone[0] != "20260101-090000-1" {
		t.Errorf("pruned %v", gone)
	}
	if _, err := os.Stat(filepath.Join(dir, "20260504-100000-2")); err != nil {
		t.Error("incomplete directory was removed")
	}
	if gone, _ := Prune(dir, 0, t0.AddDate(5, 0, 0)); len(gone) != 0 {
		t.Errorf("retention 0 pruned %v", gone)
	}
}

func TestListMissingDir(t *testing.T) {
	list, _, err := List(filepath.Join(t.TempDir(), "none"))
	if err != nil || list != nil {
		t.Errorf("%v %v", list, err)
	}
}

func TestValidID(t *testing.T) {
	for id, want := range map[string]bool{
		"20260504-090000-1": true, "manual-20260504-090000": true,
		"": false, ".": false, "..": false, "a..b": false, `a\b`: false, "a/b": false, ".hidden": false,
	} {
		if ValidID(id) != want {
			t.Errorf("ValidID(%q) = %v", id, !want)
		}
	}
}
