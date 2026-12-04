// SPDX-License-Identifier: MIT

package report

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/r4d1um/regwatch/internal/folders"
	"github.com/r4d1um/regwatch/internal/folders/folderstest"
)

func scenarioFolders(t *testing.T) *Folders {
	t.Helper()
	sc := folderstest.InstallScenario()
	cfg := folders.Config{Roots: []string{`C:\`}, Exclude: []string{`C:\Windows`}}
	b, err := folders.Before(context.Background(), sc.Before, cfg, filepath.Join(t.TempDir(), "b.gz"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := b.Compare(context.Background(), sc.After)
	if err != nil {
		t.Fatal(err)
	}
	f, err := folders.NewFilter(folders.Defaults(), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	return NewFolders(cfg.Roots, cfg.Exclude, res, f)
}

func TestNewFolders(t *testing.T) {
	f := scenarioFolders(t)
	var kept, noise []string
	for _, c := range f.Changes {
		kept = append(kept, c.Kind+" "+c.Path)
	}
	for _, c := range f.Noise {
		noise = append(noise, c.Noise+" "+c.Path)
	}
	wantKept := []string{
		`folder_added C:\Program Files\Contoso\Widget`,
		`folder_added C:\ProgramData\Contoso`,
		`folder_added C:\ProgramData\Package Cache`,
		`folder_added C:\Users\ops\AppData\Local\Contoso\Widget`,
		`folder_added C:\Users\ops\AppData\Local\Temp\{8B2F7C11-3E5D-4A90-B6C2-7D1E9F0A4C55}`,
		`folder_added C:\Users\ops\AppData\Roaming\Contoso`,
		`folder_added C:\Users\ops\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Contoso Widget`,
		`folder_deleted C:\Program Files\Contoso\old`,
		`folder_deleted C:\Users\ops\AppData\Local\Contoso\WidgetUpdater`,
	}
	wantNoise := []string{
		`msi-rollback C:\Config.Msi`,
		`error-reporting C:\ProgramData\Microsoft\Windows\WER\ReportArchive`,
		`user-shell-caches C:\Users\ops\AppData\Local\Microsoft\Windows\INetCache\IE\K3J9X2QZ`,
	}
	if strings.Join(kept, "\n") != strings.Join(wantKept, "\n") {
		t.Errorf("kept:\n%s", strings.Join(kept, "\n"))
	}
	if strings.Join(noise, "\n") != strings.Join(wantNoise, "\n") {
		t.Errorf("noise:\n%s", strings.Join(noise, "\n"))
	}
	if n := len((&Report{Folders: f}).CleanupFolders()); n != 7 {
		t.Errorf("cleanup folders = %d", n)
	}
}

func TestHTMLFolders(t *testing.T) {
	r := &Report{Schema: Schema, Session: Session{ID: "s1"}, Folders: scenarioFolders(t)}
	var buf bytes.Buffer
	if err := r.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, want := range []string{
		`<span>Folders added</span><b>7</b>`,
		`<h2>Folders</h2>`,
		`<td class="s k"><span class="tag folder_added">folder added</span></td><td><code>C:\Program Files\Contoso\Widget</code></td><td class="s r" data-l="Files">8</td><td class="s r" data-l="Subfolders">4</td><td class="s r" data-l="Size">12.0 MB</td>`,
		`<span class="tag folder_deleted">folder deleted</span></td><td><code>C:\Users\ops\AppData\Local\Contoso\WidgetUpdater</code></td><td class="s r none">-</td><td class="s r" data-l="Subfolders">1</td>`,
		`Filtered as noise (3)`,
		`<code>C:\Config.Msi</code><br><span class="muted">rule: msi-rollback</span>`,
		`Folders that could not be read (1 before, 1 after; not compared)`,
		`<tr><td><code>C:\ProgramData\Locked</code></td><td class="s muted">before and after</td></tr>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML misses %q", want)
		}
	}

	r.Folders = nil
	buf.Reset()
	if err := r.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "Folders") {
		t.Error("folder section shown without a listing")
	}
}

func TestCleanupScript(t *testing.T) {
	f := scenarioFolders(t)
	f.Changes = append(f.Changes, FolderChange{Kind: FolderAdded, Path: `C:\Users\ops\AppData\Roaming\O'Brien’s Tools\Zürich`, Files: 1, Bytes: 7})
	r := &Report{Version: "1.2.3", Session: Session{ID: "s1", Rule: "setup-exe",
		Started: time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC), Ended: time.Date(2026, 5, 4, 9, 0, 41, 0, time.UTC)}, Folders: f}
	s := string(CleanupScript(r))
	if !strings.HasPrefix(s, "\ufeff# regwatch cleanup script\r\n") {
		t.Errorf("no BOM or header: %q", s[:40])
	}
	if strings.Contains(strings.ReplaceAll(s, "\r\n", ""), "\n") {
		t.Error("line ends must be CRLF")
	}
	for _, want := range []string{
		"# Session s1 (setup-exe), 2026-05-04 09:00:00Z - 2026-05-04 09:00:41Z, regwatch 1.2.3\r\n",
		"    @{ Path = 'C:\\Program Files\\Contoso\\Widget'; Files = 8; Bytes = 12531712 },\r\n",
		"    @{ Path = 'C:\\Users\\ops\\AppData\\Roaming\\O''Brien’’s Tools\\Zürich'; Files = 1; Bytes = 7 }\r\n)\r\n",
		"param([switch]$Apply, [switch]$Force)",
		"$op.fFlags = 0x0454",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script misses %q", want)
		}
	}
	for _, bad := range []string{`Config.Msi`, `Contoso\old`, `WidgetUpdater`, `INetCache`} {
		if strings.Contains(s, bad) {
			t.Errorf("script must not touch %s (noise or deleted)", bad)
		}
	}
	// apart from the paths, the script is ASCII
	for i, line := range strings.Split(strings.TrimPrefix(s, "\ufeff"), "\r\n") {
		if strings.Contains(line, "@{ Path") {
			continue
		}
		for _, r := range line {
			if r > 127 {
				t.Errorf("line %d not ASCII: %q", i+1, line)
				break
			}
		}
	}
	if !utf8.ValidString(s) {
		t.Error("not UTF-8")
	}

	empty := string(CleanupScript(&Report{Session: Session{ID: "s2"}}))
	if !strings.Contains(empty, "$folders = @(\r\n)\r\n") || !strings.Contains(empty, "Nothing to do.") {
		t.Error("script without folders should say there is nothing to do")
	}
}

func TestHumanNumbers(t *testing.T) {
	for in, want := range map[float64]string{0.0004: "0s", 0.0123: "12ms", 41.26: "41.3s", 125: "2m5s"} {
		if got := secs(in); got != want {
			t.Errorf("secs(%v) = %q, want %q", in, got, want)
		}
	}
	for n, want := range map[int64]string{0: "0 bytes", 1023: "1023 bytes", 1024: "1.0 KB", 12464128: "11.9 MB", 3 << 30: "3.0 GB"} {
		if got := humanSize(n); got != want {
			t.Errorf("humanSize(%d) = %q, want %q", n, got, want)
		}
	}
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 312455: "312,455", 1234567: "1,234,567", -4500: "-4,500"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
}
