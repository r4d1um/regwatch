// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/report"
)

// TestEndToEnd runs the real watcher against a fake installer
// (tools/fakesetup) and checks the report: ETW detection, suspend,
// "reg save" snapshots, child processes, the diff and the undo file.
//
// It changes the registry (keys named RegWatchE2E, removed afterwards) and
// needs administrator rights, so it only runs with REGWATCH_E2E=1.
func TestEndToEnd(t *testing.T) {
	if os.Getenv("REGWATCH_E2E") != "1" {
		t.Skip("set REGWATCH_E2E=1 (needs administrator rights, writes test keys to the registry)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	dir := t.TempDir()
	regwatch := filepath.Join(dir, "regwatch.exe")
	setup := filepath.Join(dir, "contoso-widget-setup.exe") // matches rule "setup-exe"
	build(t, regwatch, ".")
	build(t, setup, "../../tools/fakesetup")

	prepareKeys(t)
	froot := prepareFolders(t, dir)

	// 1. Start the watcher and wait until ETW delivers events.
	data := filepath.Join(dir, "data")
	// The console run also logs registry events; the service test runs
	// without, so both paths are covered. Folders are listed only below
	// the test folder (the live test in internal/folders lists the drive).
	w := exec.CommandContext(ctx, regwatch, "run", "-data", data, "-grace", "3s", "-once", "-listen", "", "-registry-log",
		"-folders-root", froot, "-folder-log")
	stdout, err := w.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	w.Stderr = w.Stdout
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	logDone := make(chan struct{})
	go func() {
		defer close(logDone)
		sc := bufio.NewScanner(stdout)
		once := false
		for sc.Scan() {
			t.Log("regwatch: " + sc.Text())
			if !once && strings.Contains(sc.Text(), "watching process starts") {
				once = true
				close(ready)
			}
		}
	}()
	select {
	case <-ready:
	case <-logDone:
		_ = w.Wait()
		t.Fatal("regwatch run exited before it was ready")
	case <-time.After(60 * time.Second):
		_ = w.Process.Kill()
		<-logDone
		t.Fatal("regwatch run did not get ready")
	}

	// 2. Run the fake installer.
	sc := exec.CommandContext(ctx, setup)
	sc.Env = append(os.Environ(), "REGWATCH_E2E_FOLDERS="+froot)
	out, err := sc.CombinedOutput()
	t.Logf("fakesetup: %s", strings.TrimSpace(string(out)))
	if err != nil {
		_ = w.Process.Kill()
		<-logDone
		t.Fatalf("fakesetup: %v", err)
	}

	// 3. The watcher exits after the first report (-once).
	werr := make(chan error, 1)
	go func() { <-logDone; werr <- w.Wait() }()
	select {
	case err := <-werr:
		if err != nil {
			t.Fatalf("regwatch run: %v", err)
		}
	case <-time.After(3 * time.Minute):
		_ = w.Process.Kill()
		<-werr
		t.Fatal("no report within 3 minutes")
	}

	reports, _ := filepath.Glob(filepath.Join(data, "reports", "*", "report.json"))
	if len(reports) != 1 {
		t.Fatalf("want 1 report, found %v", reports)
	}
	r := checkInstallReport(t, reports[0], dir)
	checkWriters(t, r)
	checkCreators(t, r, froot)
	checkFolders(t, r, reports[0], froot)
}

// prepareFolders creates the test folder with a folder fakesetup keeps
// and one it deletes.
func prepareFolders(t *testing.T, dir string) string {
	t.Helper()
	root := filepath.Join(dir, "fsroot")
	for _, p := range []string{`Existing\keep.txt`, `Doomed\sub\gone.txt`} {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// checkFolders checks the folder changes of fakesetup and runs the
// report's cleanup.ps1: a dry run first, then -Apply.
func checkFolders(t *testing.T, r report.Report, reportJSON, root string) {
	t.Helper()
	if r.Folders == nil {
		t.Fatalf("no folders in the report; warnings %q", r.Warnings)
	}
	f := r.Folders
	t.Logf("folders: before %+v, after %+v", f.Before, f.After)
	got := map[string]report.FolderChange{}
	for _, c := range f.Changes {
		t.Logf("%s %s files=%d dirs=%d bytes=%d", c.Kind, c.Path, c.Files, c.Dirs, c.Bytes)
		got[c.Kind+" "+strings.ToLower(c.Path)] = c
	}
	for _, c := range f.Noise {
		t.Errorf("own folder filtered as noise: %+v", c)
	}
	key := func(kind, name string) string { return kind + " " + strings.ToLower(filepath.Join(root, name)) }
	if c, ok := got[key("folder_added", "Contoso Widget")]; !ok || c.Files != 2 || c.Dirs != 1 || c.Bytes != 1010 {
		t.Errorf("Contoso Widget: %+v (found %v)", c, ok)
	}
	if _, ok := got[key("folder_added", "FromChild")]; !ok {
		t.Error("folder of the child cmd.exe missing")
	}
	if c, ok := got[key("folder_deleted", "Doomed")]; !ok || c.Dirs != 1 {
		t.Errorf("Doomed: %+v (found %v)", c, ok)
	}
	if len(f.Changes) != 3 {
		t.Errorf("want exactly 3 folder changes below the test folder, got %d", len(f.Changes))
	}

	script := filepath.Join(filepath.Dir(reportJSON), "cleanup.ps1")
	run := func(args ...string) string {
		out, err := exec.Command("powershell.exe", append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script}, args...)...).CombinedOutput()
		t.Logf("cleanup.ps1 %v:\n%s", args, out)
		if err != nil {
			t.Fatalf("cleanup.ps1 %v: %v", args, err)
		}
		return string(out)
	}
	exists := func(name string) bool { _, err := os.Stat(filepath.Join(root, name)); return err == nil }
	if out := run(); !strings.Contains(out, "Dry run") || !exists(`Contoso Widget\widget.dll`) {
		t.Error("dry run changed something")
	}
	run("-Apply")
	if exists("Contoso Widget") || exists("FromChild") {
		t.Error("cleanup.ps1 -Apply left a new folder")
	}
	if !exists(`Existing\keep.txt`) {
		t.Error("cleanup.ps1 touched a folder that existed before")
	}
}

// checkCreators checks that the folder log named the creator of each new
// test folder: fakesetup for Contoso Widget, the child cmd.exe for
// FromChild. It runs before checkFolders, whose cleanup removes them.
func checkCreators(t *testing.T, r report.Report, root string) {
	t.Helper()
	if r.Folders == nil || r.Folders.Log == nil {
		t.Fatal("no folder log in the report although it was turned on")
	}
	l := r.Folders.Log
	t.Logf("folder log: %d events, %d folder creates, %d new folders, %d of session processes, %d listed, %d inside, lost %d/%d",
		l.Events, l.DirCreates, l.Created, l.Watched, l.Attributed, l.Inside, l.EventsLost, l.BuffersLost)
	for _, u := range l.Unmatched {
		t.Logf("unmatched folder: %+v", u)
	}
	want := map[string]string{"contoso widget": "contoso-widget-setup.exe", "fromchild": "cmd.exe"}
	for _, c := range r.Folders.Changes {
		if c.Kind != report.FolderAdded {
			continue
		}
		var names []string
		for _, w := range c.Creators {
			names = append(names, fmt.Sprintf("%s(%d)%s", strings.ToLower(filepath.Base(w.Image)), w.PID, map[bool]string{true: "~"}[w.Partial]))
		}
		t.Logf("%s %s by %v", c.Kind, c.Path, names)
		w, ok := want[strings.ToLower(filepath.Base(c.Path))]
		if !ok || !strings.EqualFold(filepath.Dir(c.Path), root) {
			continue
		}
		if len(names) != 1 || !strings.HasPrefix(names[0], w+"(") || strings.HasSuffix(names[0], "~") {
			t.Errorf("%s: creators %v, want %s", c.Path, names, w)
		}
	}
}

// checkWriters checks that the registry log named the writer of each test
// change: fakesetup for its own writes, the child reg.exe for FromChild.
func checkWriters(t *testing.T, r report.Report) {
	t.Helper()
	l := r.RegistryLog
	if l == nil {
		t.Fatal("no registry_log in the report although -registry-log was set")
	}
	t.Logf("registry log: %d events, %d of session processes, %d writes, %d attributed, %d unresolved, lost %d/%d",
		l.Events, l.WatchedEvents, l.Writes, l.Attributed, l.Unresolved, l.EventsLost, l.BuffersLost)
	for _, u := range l.Unmatched {
		if strings.Contains(u.Key, "RegWatchE2E") {
			t.Logf("unmatched write of ours: %+v", u)
		}
	}
	for _, c := range r.Changes {
		if !strings.Contains(c.Key, "RegWatchE2E") {
			continue
		}
		v := ""
		if c.Value != nil {
			v = *c.Value
		}
		var names []string
		for _, w := range c.Writers {
			names = append(names, fmt.Sprintf("%s(%d)%s", strings.ToLower(filepath.Base(w.Image)), w.PID, map[bool]string{true: "~"}[w.Partial]))
		}
		t.Logf("%s %s [%s] by %v", c.Kind, c.Key, v, names)
		want := "contoso-widget-setup.exe"
		if v == "FromChild" || (c.Kind == "key_added" && strings.HasSuffix(c.Key, `\Child`)) {
			want = "reg.exe"
		}
		if len(names) == 0 || !strings.HasPrefix(names[0], want+"(") {
			t.Errorf("%s %s [%s]: writers %v, want %s", c.Kind, c.Key, v, names, want)
		}
	}
}

// checkInstallReport checks the report of one fakesetup run: session,
// processes, the expected changes, and that its undo file reverts them.
func checkInstallReport(t *testing.T, reportJSON, dir string) report.Report {
	t.Helper()
	raw, err := os.ReadFile(reportJSON)
	if err != nil {
		t.Fatal(err)
	}
	var r report.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	t.Logf("report %s: %+v, %d filtered, warnings %q", reportJSON, r.Summary, r.Filtered, r.Warnings)

	// 4. Session and processes.
	if r.Session.Rule != "setup-exe" {
		t.Errorf("rule = %q, want setup-exe", r.Session.Rule)
	}
	var sawSetup, sawChild bool
	setupPID := uint32(0)
	for _, p := range r.Session.Processes {
		if strings.EqualFold(filepath.Base(p.Image), "contoso-widget-setup.exe") {
			setupPID = p.PID
		}
	}
	for _, p := range r.Session.Processes {
		t.Logf("process %d (parent %d) %s %q joined=%q", p.PID, p.ParentPID, p.Image, p.CommandLine, p.Joined)
		name := strings.ToLower(filepath.Base(p.Image))
		switch {
		case name == "contoso-widget-setup.exe":
			sawSetup = true
			if !strings.Contains(p.Image, `:\`) {
				t.Errorf("setup image %q is not a DOS path", p.Image)
			}
		case name == "reg.exe" && p.ParentPID == setupPID:
			// reg.exe often exits before its command line can be read;
			// the report then has the image only (see docs/design.md).
			sawChild = p.Joined == fmt.Sprintf("child of %d", setupPID)
		}
	}
	if !sawSetup || !sawChild {
		t.Errorf("processes: setup seen %v, child reg.exe joined %v", sawSetup, sawChild)
	}
	for _, warn := range r.Warnings {
		if strings.Contains(warn, "could not suspend") || strings.Contains(warn, "dirty") {
			t.Errorf("unexpected warning: %s", warn)
		}
	}

	// 5. The expected changes, and nothing of ours filtered as noise.
	find := func(kind, keySuffix, value string) *report.Change {
		for i, c := range r.Changes {
			v := ""
			if c.Value != nil {
				v = *c.Value
			}
			if string(c.Kind) == kind && strings.HasSuffix(strings.ToLower(c.Key), strings.ToLower(keySuffix)) && v == value {
				return &r.Changes[i]
			}
		}
		return nil
	}
	want := []struct{ kind, key, value, display string }{
		{"key_added", `HKLM\SOFTWARE\RegWatchE2E\Contoso Widget`, "", ""},
		{"value_added", `HKLM\SOFTWARE\RegWatchE2E\Contoso Widget`, "Version", "1.2.3"},
		{"value_added", `HKLM\SOFTWARE\RegWatchE2E\Contoso Widget`, "InstallCount", "7"},
		{"value_changed", `HKLM\SOFTWARE\RegWatchE2E\Existing`, "Mode", "new"},
		{"value_deleted", `HKLM\SOFTWARE\RegWatchE2E\Existing`, "Obsolete", ""},
		{"key_added", `HKLM\SOFTWARE\RegWatchE2E\Child`, "", ""},
		{"value_added", `HKLM\SOFTWARE\RegWatchE2E\Child`, "FromChild", "yes"},
		{"key_added", `\Software\RegWatchE2E`, "", ""}, // HKU\<sid>\Software\RegWatchE2E
		{"value_added", `\Software\RegWatchE2E\Settings`, "Theme", "dark"},
	}
	for _, w := range want {
		c := find(w.kind, w.key, w.value)
		if c == nil {
			t.Errorf("missing %s %s %q", w.kind, w.key, w.value)
			continue
		}
		if w.display != "" && (c.New == nil || !strings.Contains(c.New.Display, w.display)) {
			t.Errorf("%s %q: new value %+v, want %q", w.key, w.value, c.New, w.display)
		}
	}
	for _, c := range r.Noise {
		if strings.Contains(c.Key, "RegWatchE2E") {
			t.Errorf("own change filtered as noise: %+v", c)
		}
	}

	// 6. undo.reg: the full file is written; import only the part for our
	// test keys (the runner's other changes stay untouched) and check that
	// it really reverts them.
	full, err := os.ReadFile(filepath.Join(filepath.Dir(reportJSON), "undo.reg"))
	if err != nil {
		t.Fatal(err)
	}
	if len(full) < 4 || full[0] != 0xFF || full[1] != 0xFE {
		t.Fatal("undo.reg is not UTF-16LE with BOM")
	}
	own := r
	own.Changes = nil
	for _, c := range r.Changes {
		if strings.Contains(c.Key, "RegWatchE2E") {
			own.Changes = append(own.Changes, c)
		}
	}
	undo := filepath.Join(dir, "undo-e2e.reg")
	if err := os.WriteFile(undo, report.UndoFile(own.DiffChanges()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("undo for the test keys:\n%s", report.UndoText(own.DiffChanges()))
	reg(t, "import", undo)

	if exists(`HKLM\SOFTWARE\RegWatchE2E\Contoso Widget`, "") || exists(`HKLM\SOFTWARE\RegWatchE2E\Child`, "") ||
		exists(`HKCU\Software\RegWatchE2E`, "") {
		t.Error("undo did not remove the added keys")
	}
	if q := query(t, `HKLM\SOFTWARE\RegWatchE2E\Existing`, "Mode"); !strings.Contains(q, "old") {
		t.Errorf("undo did not restore Mode=old: %s", q)
	}
	if !exists(`HKLM\SOFTWARE\RegWatchE2E\Existing`, "Obsolete") {
		t.Error("undo did not restore the deleted value Obsolete")
	}
	return r
}

// prepareKeys removes the test keys (also after the test) and creates the
// values fakesetup changes and deletes.
func prepareKeys(t *testing.T) {
	t.Helper()
	cleanup := func() {
		for _, k := range []string{`HKLM\SOFTWARE\RegWatchE2E`, `HKCU\Software\RegWatchE2E`} {
			_ = exec.Command("reg.exe", "delete", k, "/f").Run()
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	reg(t, "add", `HKLM\SOFTWARE\RegWatchE2E\Existing`, "/v", "Mode", "/d", "old", "/f")
	reg(t, "add", `HKLM\SOFTWARE\RegWatchE2E\Existing`, "/v", "Obsolete", "/d", "x", "/f")
}

func build(t *testing.T, out, pkg string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", out, pkg)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, b)
	}
}

func reg(t *testing.T, args ...string) {
	t.Helper()
	if b, err := exec.Command("reg.exe", args...).CombinedOutput(); err != nil {
		t.Fatalf("reg %s: %v: %s", strings.Join(args, " "), err, b)
	}
}

func query(t *testing.T, key, value string) string {
	t.Helper()
	b, err := exec.Command("reg.exe", "query", key, "/v", value).CombinedOutput()
	if err != nil {
		return fmt.Sprintf("(%v) %s", err, b)
	}
	return string(b)
}

func exists(key, value string) bool {
	args := []string{"query", key}
	if value != "" {
		args = append(args, "/v", value)
	}
	return exec.Command("reg.exe", args...).Run() == nil
}
