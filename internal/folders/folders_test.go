// SPDX-License-Identifier: MIT

package folders_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/folders"
	"github.com/r4d1um/regwatch/internal/folders/folderstest"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[strings.ToUpper(k)] }
}

func TestExpand(t *testing.T) {
	get := env(map[string]string{"SYSTEMDRIVE": "C:", "SYSTEMROOT": `C:\Windows`})
	for in, want := range map[string]string{
		`%SystemDrive%\`:              `C:\`,
		`%SystemRoot%\Temp`:           `C:\Windows\Temp`,
		`%Nope%\x`:                    `%Nope%\x`,
		`100% sure`:                   `100% sure`,
		`%%`:                          `%%`,
		`a%SystemDrive%b%SystemRoot%`: `aC:bC:\Windows`,
	} {
		if got := folders.Expand(in, get); got != want {
			t.Errorf("Expand(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanRootAndUnder(t *testing.T) {
	for in, want := range map[string]string{`C:\`: `C:\`, `C:`: `C:\`, `C:\\`: `C:\`, `D:\Games\`: `D:\Games`, `/tmp/x/`: `\tmp\x`, `\`: `\`} {
		if got := folders.CleanRoot(in); got != want {
			t.Errorf("CleanRoot(%q) = %q, want %q", in, got, want)
		}
	}
	for _, c := range []struct {
		p, dir string
		want   bool
	}{
		{`C:\Program Files\X`, `C:\Program Files`, true},
		{`C:\program files`, `C:\Program Files`, true},
		{`C:\Program Files (x86)`, `C:\Program Files`, false},
		{`C:\Anything`, `C:\`, true},
		{`C:\Pro`, `C:\Program Files`, false},
	} {
		if got := folders.Under(c.p, c.dir); got != c.want {
			t.Errorf("Under(%q, %q) = %v", c.p, c.dir, got)
		}
	}
}

var sampleEnv = env(map[string]string{"SYSTEMDRIVE": "C:", "SYSTEMROOT": `C:\Windows`, "PROGRAMDATA": `C:\ProgramData`,
	"PROGRAMFILES": `C:\Program Files`, "PROGRAMFILES(X86)": `C:\Program Files (x86)`})

func defaultCfg() folders.Config {
	get := sampleEnv
	cfg := folders.Config{}
	for _, r := range folders.DefaultRoots {
		cfg.Roots = append(cfg.Roots, folders.Expand(r, get))
	}
	for _, e := range folders.DefaultExclude {
		cfg.Exclude = append(cfg.Exclude, folders.Expand(e, get))
	}
	return cfg
}

func paths(fs []folders.Folder) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Path
	}
	return out
}

func TestScenario(t *testing.T) {
	sc := folderstest.InstallScenario()
	ctx := context.Background()
	b, err := folders.Before(ctx, sc.Before, defaultCfg(), filepath.Join(t.TempDir(), "before.gz"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := b.Compare(ctx, sc.After)
	if err != nil {
		t.Fatal(err)
	}
	wantAdded := []string{
		`C:\Config.Msi`,
		`C:\Program Files\Contoso\Widget`,
		`C:\ProgramData\Contoso`,
		`C:\ProgramData\Microsoft\Windows\WER\ReportArchive`,
		`C:\ProgramData\Package Cache`,
		`C:\Users\ops\AppData\Local\Contoso\Widget`,
		`C:\Users\ops\AppData\Local\Microsoft\Windows\INetCache\IE\K3J9X2QZ`,
		`C:\Users\ops\AppData\Local\Temp\{8B2F7C11-3E5D-4A90-B6C2-7D1E9F0A4C55}`,
		`C:\Users\ops\AppData\Roaming\Contoso`,
		`C:\Users\ops\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Contoso Widget`,
	}
	if got := strings.Join(paths(res.Added), "\n"); got != strings.Join(wantAdded, "\n") {
		t.Errorf("added:\n%s\nwant:\n%s", got, strings.Join(wantAdded, "\n"))
	}
	w := res.Added[1]
	if w.Files != 8 || w.Dirs != 4 || w.Bytes != 5242880+1048576+2097152+3145728+786432+131072+40960+38912 {
		t.Errorf("Contoso\\Widget measured as %+v", w)
	}
	if res.Added[2].Files != 1 || res.Added[2].Dirs != 2 { // ProgramData\Contoso: Widget, Widget\cache
		t.Errorf("ProgramData\\Contoso measured as %+v", res.Added[2])
	}
	wantDeleted := []string{`C:\Program Files\Contoso\old`, `C:\Users\ops\AppData\Local\Contoso\WidgetUpdater`}
	if got := paths(res.Deleted); strings.Join(got, "|") != strings.Join(wantDeleted, "|") {
		t.Errorf("deleted = %q, want %q", got, wantDeleted)
	}
	if res.Deleted[1].Dirs != 1 {
		t.Errorf("WidgetUpdater should hold 1 folder (logs): %+v", res.Deleted[1])
	}
	if res.Before.Denied != 1 || res.Before.DeniedSample[0] != `C:\ProgramData\Locked` || res.After.Denied != 1 {
		t.Errorf("denied: before %+v after %+v", res.Before, res.After)
	}
	if res.Incomplete {
		t.Error("incomplete")
	}
}

func TestDeniedNeverLooksNew(t *testing.T) {
	tree := folderstest.Tree{`C:\Data\a\x.txt`: 1, `C:\Data\b\y.txt`: 1}
	before := folderstest.New(tree, nil, []string{`C:\Data\a`})
	after := folderstest.New(folderstest.Tree{`C:\Data\a\x.txt`: 1, `C:\Data\a\new\z.txt`: 1, `C:\Data\b\y.txt`: 1, `C:\Data\b\old\`: 0}, nil, []string{`C:\Data\b`})
	cfg := folders.Config{Roots: []string{`C:\`}}
	b, err := folders.Before(context.Background(), before, cfg, filepath.Join(t.TempDir(), "b.gz"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := b.Compare(context.Background(), after)
	if err != nil {
		t.Fatal(err)
	}
	// a was unreadable before (so a\new is unknown), b is unreadable after
	// (so nothing below it counts as deleted or new).
	if len(res.Added) != 0 || len(res.Deleted) != 0 {
		t.Errorf("added %q deleted %q", paths(res.Added), paths(res.Deleted))
	}
}

func TestRootsExcludesLinks(t *testing.T) {
	tree := folderstest.Tree{`D:\Games\x\a.bin`: 5, `D:\Games\skip\b.bin`: 1, `D:\Other\c\`: 0}
	before := folderstest.New(tree, []string{`D:\Games\link`}, nil)
	after := folderstest.New(folderstest.Tree{
		`D:\Games\x\a.bin`: 5, `D:\Games\skip\b.bin`: 1, `D:\Games\skip\new\`: 0, `D:\Other\c\`: 0, `D:\Other\new\`: 0,
		`D:\Games\x\inner\`: 0, `E:\New\`: 0,
	}, []string{`D:\Games\link`, `D:\Games\x\inner\lnk`}, nil)
	// D:\Games\Sub nested in D:\Games is covered once; E:\ does not exist
	// before, so all of E:\ is new afterwards.
	cfg := folders.Config{Roots: []string{`D:\Games\`, `D:\Games\x`, `E:\`}, Exclude: []string{`?:\Games\SKIP`}}
	b, err := folders.Before(context.Background(), before, cfg, filepath.Join(t.TempDir(), "b.gz"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := b.Compare(context.Background(), after)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(paths(res.Added), "|"), `D:\Games\x\inner|E:\`; got != want {
		t.Errorf("added %q, want %q", got, want)
	}
	if res.Added[0].Files != 0 || res.Added[0].Dirs != 0 {
		t.Errorf("a link inside a new folder is neither file nor folder: %+v", res.Added[0])
	}
	if res.Before.Dirs != 2 { // D:\Games, D:\Games\x; link and excluded folder not listed
		t.Errorf("before listed %d folders", res.Before.Dirs)
	}
}

func TestLimit(t *testing.T) {
	sc := folderstest.InstallScenario()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	sc.Before.OnList = func(string) { time.Sleep(5 * time.Millisecond) }
	if _, err := folders.Before(ctx, sc.Before, defaultCfg(), filepath.Join(t.TempDir(), "b.gz")); !errors.Is(err, folders.ErrLimit) {
		t.Fatalf("before: err = %v, want ErrLimit", err)
	}

	sc.Before.OnList = nil
	b, err := folders.Before(context.Background(), sc.Before, defaultCfg(), filepath.Join(t.TempDir(), "b.gz"))
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	sc.After.OnList = func(string) { time.Sleep(5 * time.Millisecond) }
	res, err := b.Compare(ctx2, sc.After)
	if err != nil || !res.Incomplete || len(res.Deleted) != 0 {
		t.Fatalf("after: err %v, incomplete %v, deleted %d", err, res.Incomplete, len(res.Deleted))
	}
}

func TestFilter(t *testing.T) {
	f, err := folders.NewFilter(append(folders.Defaults(), folders.Rule{Name: "tmp", Path: `%TEMP%\**`}),
		env(map[string]string{"TEMP": `C:\Users\ops\AppData\Local\Temp`}))
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{
		`C:\Config.Msi`:                        "msi-rollback",
		`D:\config.msi`:                        "msi-rollback",
		`C:\ProgramData\Microsoft\Windows\WER`: "error-reporting",
		`C:\ProgramData\Microsoft\Windows\WER\ReportArchive\x`:                              "error-reporting",
		`C:\Users\ops\AppData\Local\Microsoft\Windows\INetCache\IE\ABC`:                     "user-shell-caches",
		`C:\Users\ops\AppData\Local\Temp\{8B2F7C11}`:                                        "tmp",
		`C:\Program Files\Contoso\Widget`:                                                   "",
		`C:\Users\ops\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Contoso Widget`: "",
	} {
		got, _ := f.Match(p)
		if got != want {
			t.Errorf("Match(%q) = %q, want %q", p, got, want)
		}
	}
	if _, err := folders.NewFilter([]folders.Rule{{Name: "x"}}, os.Getenv); err == nil {
		t.Error("empty pattern accepted")
	}
}

// TestOSLister runs the walk on real folders: symbolic links are not
// followed and an unreadable folder is skipped on both sides.
func TestOSLister(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks and chmod need other handling on Windows; covered by the live test")
	}
	root := t.TempDir()
	mk := func(p string, data string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if data != "" {
			if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("keep/a.txt", "a")
	mk("locked/x/y.txt", "y")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "big.bin"), make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "keep", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o755) })
	if os.Getuid() == 0 {
		t.Log("running as root: the locked folder stays readable")
	}

	cfg := folders.Config{Roots: []string{folders.FromNative(root)}}
	b, err := folders.Before(context.Background(), folders.OS{}, cfg, filepath.Join(t.TempDir(), "b.gz"))
	if err != nil {
		t.Fatal(err)
	}
	mk("new/sub/one.txt", "12345")
	mk("new/two.txt", "123")
	if err := os.Symlink(outside, filepath.Join(root, "new", "outside")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "keep")); err != nil {
		t.Fatal(err)
	}
	res, err := b.Compare(context.Background(), folders.OS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Added) != 1 || !strings.HasSuffix(res.Added[0].Path, `\new`) {
		t.Fatalf("added %+v", res.Added)
	}
	if a := res.Added[0]; a.Files != 2 || a.Dirs != 1 || a.Bytes != 8 {
		t.Errorf("new measured as %+v (the link to a folder must not count or be followed)", a)
	}
	if len(res.Deleted) != 1 || !strings.HasSuffix(res.Deleted[0].Path, `\keep`) {
		t.Errorf("deleted %+v", res.Deleted)
	}
	if os.Getuid() != 0 && (res.Before.Denied != 1 || res.After.Denied != 1) {
		t.Errorf("locked folder: before %+v after %+v", res.Before, res.After)
	}
}

// TestShallowRoot: "C:\*" records the top-level folders only. A new
// top-level folder is found and measured in full, a deleted one is listed,
// changes inside known top-level folders are not seen, and a top-level
// folder that is a root of its own is left to that root.
func TestShallowRoot(t *testing.T) {
	before := folderstest.New(folderstest.Tree{
		`C:\Data\a\x.txt`: 1, `C:\Old\y.txt`: 1, `C:\Program Files\App\z.dll`: 1, `C:\Windows\System32\k.dll`: 1,
	}, nil, nil)
	after := folderstest.New(folderstest.Tree{
		`C:\Data\a\x.txt`: 1, `C:\Data\inside\new.txt`: 1, `C:\Program Files\App\z.dll`: 1, `C:\Program Files\New\n.dll`: 1,
		`C:\Windows\System32\k.dll`: 1, `C:\Tool\bin\t.exe`: 7, `C:\Tool\readme.txt`: 3, `C:\Windows\NewInWindows\`: 0,
	}, nil, nil)
	cfg := folders.Config{Roots: []string{`C:\*`, `C:\Program Files`}, Exclude: []string{`C:\Windows`}}
	b, err := folders.Before(context.Background(), before, cfg, filepath.Join(t.TempDir(), "b.gz"))
	if err != nil {
		t.Fatal(err)
	}
	// listed: C:\ itself, C:\Program Files and C:\Program Files\App; the
	// top-level folders are only recorded.
	if n := before.Calls(); n != 3 {
		t.Errorf("first listing read %d folders, want 3", n)
	}
	if b.Stats.Dirs != 5 { // C:\, Data, Old, Program Files, App
		t.Errorf("first listing counted %d folders, want 5", b.Stats.Dirs)
	}
	res, err := b.Compare(context.Background(), after)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(paths(res.Added), "|"), `C:\Tool|C:\Program Files\New`; got != want {
		t.Errorf("added %q, want %q", got, want)
	}
	if tool := res.Added[0]; tool.Files != 2 || tool.Dirs != 1 || tool.Bytes != 10 {
		t.Errorf("C:\\Tool measured as %+v", tool)
	}
	if got, want := strings.Join(paths(res.Deleted), "|"), `C:\Old`; got != want {
		t.Errorf("deleted %q, want %q", got, want)
	}
}

func TestRootsCovered(t *testing.T) {
	tree := folderstest.Tree{`C:\A\B\f.txt`: 1, `C:\A\C\g.txt`: 1}
	for _, c := range []struct {
		roots []string
		calls int
	}{
		{[]string{`C:\A`, `C:\A\B`, `c:\a\`}, 3}, // nested and duplicate full roots: listed once
		{[]string{`C:\A\*`, `C:\A`}, 3},          // a full root covers the same shallow one
		{[]string{`C:\*`, `C:\*\`, `C:\A\*`}, 2}, // shallow twice: once; C:\A\* stays, C:\* does not descend
	} {
		l := folderstest.New(tree, nil, nil)
		if _, err := folders.Before(context.Background(), l, folders.Config{Roots: c.roots}, filepath.Join(t.TempDir(), "b.gz")); err != nil {
			t.Fatal(err)
		}
		if l.Calls() != c.calls {
			t.Errorf("roots %q: %d folders listed, want %d", c.roots, l.Calls(), c.calls)
		}
	}
}

func TestWarm(t *testing.T) {
	sc := folderstest.InstallScenario()
	cfg := defaultCfg()
	st, err := folders.Warm(context.Background(), sc.Before, cfg)
	if err != nil {
		t.Fatal(err)
	}
	warmCalls := sc.Before.Calls()
	b, err := folders.Before(context.Background(), sc.Before, cfg, filepath.Join(t.TempDir(), "b.gz"))
	if err != nil {
		t.Fatal(err)
	}
	// the warm-up reads exactly what the first listing reads
	if sc.Before.Calls() != 2*warmCalls || st.Dirs != b.Stats.Dirs || st.Denied != b.Stats.Denied {
		t.Errorf("warm-up read %d folders (%+v), first listing %d (%+v)", warmCalls, st, sc.Before.Calls()-warmCalls, b.Stats)
	}
	ctx, cancel := context.WithCancel(context.Background())
	sc.Before.OnList = func(string) { cancel() }
	if _, err := folders.Warm(ctx, sc.Before, cfg); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled warm-up: err = %v", err)
	}
}
