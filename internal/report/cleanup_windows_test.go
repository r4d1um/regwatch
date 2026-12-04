// SPDX-License-Identifier: MIT

package report

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestCleanupScriptRuns runs cleanup.ps1 in Windows PowerShell 5.1 and, if
// installed, PowerShell 7: the dry run changes nothing, -Apply moves an
// unchanged folder to the Recycle Bin, a changed folder and a junction are
// skipped, -Force removes the changed one.
func TestCleanupScriptRuns(t *testing.T) {
	shells := []string{"powershell.exe"}
	if _, err := exec.LookPath("pwsh.exe"); err == nil {
		shells = append(shells, "pwsh.exe")
	}
	for _, shell := range shells {
		t.Run(shell, func(t *testing.T) { runCleanup(t, shell) })
	}
}

func runCleanup(t *testing.T, shell string) {
	base := t.TempDir()
	write := func(rel string, size int) {
		t.Helper()
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(`Unchanged Café\a.bin`, 100)
	write(`Unchanged Café\sub\b.bin`, 50)
	write(`Changed\c.bin`, 10)
	write(`Target\keep.bin`, 5)
	junction := filepath.Join(base, "Junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, filepath.Join(base, "Target")).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}

	r := &Report{Session: Session{ID: "t1"}, Folders: &Folders{Changes: []FolderChange{
		{Kind: FolderAdded, Path: filepath.Join(base, "Unchanged Café"), Files: 2, Dirs: 1, Bytes: 150},
		{Kind: FolderAdded, Path: filepath.Join(base, "Changed"), Files: 1, Bytes: 10},
		{Kind: FolderAdded, Path: junction, Files: 1, Bytes: 5},
		{Kind: FolderAdded, Path: filepath.Join(base, "Gone")},
		{Kind: FolderDeleted, Path: filepath.Join(base, "Target")},
	}}}
	script := filepath.Join(t.TempDir(), "cleanup.ps1")
	if err := os.WriteFile(script, CleanupScript(r), 0o644); err != nil {
		t.Fatal(err)
	}
	write(`Changed\new.bin`, 1) // changed after the report

	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(shell, append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script}, args...)...)
		out, err := cmd.CombinedOutput()
		t.Logf("%s %v:\n%s", shell, args, out)
		if err != nil {
			t.Fatalf("exit: %v", err)
		}
		return string(out)
	}
	exists := func(rel string) bool { _, err := os.Stat(filepath.Join(base, rel)); return err == nil }

	out := run()
	// Output goes through the OEM code page, so non-ASCII paths are only
	// checked by their effect.
	for _, want := range []string{"[would remove] " + filepath.Join(base, "Unchanged Caf"), "(2 files, 150 bytes)",
		"[skipped] " + filepath.Join(base, "Changed") + " - changed since the report",
		"[skipped] " + junction + " - no longer a plain folder", "[gone]    " + filepath.Join(base, "Gone"),
		"Dry run: nothing was changed"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run misses %q", want)
		}
	}
	if !exists(`Unchanged Café\sub\b.bin`) {
		t.Fatal("dry run removed something")
	}

	out = run("-Apply")
	if !strings.Contains(out, "[removed] "+filepath.Join(base, "Unchanged Caf")) || exists(`Unchanged Café`) {
		t.Errorf("unchanged folder not removed")
	}
	if !exists(`Changed\c.bin`) || !exists(`Target\keep.bin`) || !exists("Junction") {
		t.Errorf("a skipped folder (or the junction's target) was touched")
	}
	if strings.Contains(out, "Target") {
		t.Errorf("a deleted folder must never be in the script")
	}

	out = run("-Apply", "-Force")
	if !strings.Contains(out, "[removed] "+filepath.Join(base, "Changed")) || exists("Changed") {
		t.Errorf("-Force did not remove the changed folder")
	}
	if !exists(`Target\keep.bin`) {
		t.Errorf("junction target lost its files")
	}
}
