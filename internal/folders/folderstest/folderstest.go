// SPDX-License-Identifier: MIT

// Package folderstest provides an in-memory folders.Lister and a made-up
// install scenario (Contoso Widget, matching hivetest.InstallScenario).
package folderstest

import (
	"errors"
	"io/fs"
	"sort"
	"strings"
	"sync"

	"github.com/r4d1um/regwatch/internal/folders"
)

// Tree describes a file system: a key ending in a backslash is a folder,
// any other key a file with the given size. Parent folders are implied.
type Tree map[string]int64

// Mem is an in-memory Lister.
type Mem struct {
	mu     sync.Mutex
	dirs   map[string]map[string]folders.Entry // upper-case folder -> upper-case name -> entry
	denied map[string]bool
	calls  int
	// OnList, when set, is called before each listing (tests use it to
	// change the tree or to slow a listing down).
	OnList func(dir string)
}

// New builds a Mem from a tree. Folders in links are reparse points (never
// followed); folders in denied cannot be read.
func New(t Tree, links, denied []string) *Mem {
	m := &Mem{dirs: map[string]map[string]folders.Entry{}, denied: map[string]bool{}}
	for p, size := range t {
		if strings.HasSuffix(p, `\`) {
			m.addDir(strings.TrimRight(p, `\`))
			continue
		}
		dir, name := split(p)
		m.addDir(dir)
		size := size
		m.dirs[strings.ToUpper(dir)][strings.ToUpper(name)] = folders.Entry{Name: name, Size: func() int64 { return size }}
	}
	for _, l := range links {
		dir, name := split(l)
		m.addDir(dir)
		m.dirs[strings.ToUpper(dir)][strings.ToUpper(name)] = folders.Entry{Name: name, Dir: true, Link: true}
	}
	for _, d := range denied {
		m.denied[strings.ToUpper(d)] = true
	}
	return m
}

func split(p string) (dir, name string) {
	i := strings.LastIndexByte(p, '\\')
	dir, name = p[:i], p[i+1:]
	if len(dir) == 2 && dir[1] == ':' {
		dir += `\`
	}
	return dir, name
}

func (m *Mem) addDir(p string) {
	up := strings.ToUpper(p)
	if _, ok := m.dirs[up]; ok {
		return
	}
	m.dirs[up] = map[string]folders.Entry{}
	if len(p) == 3 && strings.HasSuffix(p, `:\`) {
		return // drive root
	}
	dir, name := split(p)
	m.addDir(dir)
	m.dirs[strings.ToUpper(dir)][strings.ToUpper(name)] = folders.Entry{Name: name, Dir: true}
}

// List implements folders.Lister.
func (m *Mem) List(dir string) ([]folders.Entry, error) {
	if m.OnList != nil {
		m.OnList(dir)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	up := strings.ToUpper(dir)
	es, ok := m.dirs[up]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if m.denied[up] {
		return nil, errors.New("access is denied")
	}
	out := make([]folders.Entry, 0, len(es))
	for _, e := range es {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name }) // any order: the walk sorts
	return out, nil
}

// Calls returns how many folders were listed.
func (m *Mem) Calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// Scenario holds the file systems before and after the sample install.
type Scenario struct {
	Before, After *Mem
}

// Lister returns the before or after file system (session.Deps.Folders).
func (s Scenario) Lister(after bool) folders.Lister {
	if after {
		return s.After
	}
	return s.Before
}

// InstallScenario is Contoso Widget 2.1 installing on a machine with Windows
// background activity: new folders in Program Files, ProgramData, the
// user's profile and the Start menu, a leftover extract folder in Temp, the
// old updater folder removed, plus noise (MSI rollback, error reporting,
// shell caches). C:\Users\ops\Application Data is a junction (not followed)
// and C:\ProgramData\Locked cannot be read.
func InstallScenario() Scenario {
	common := Tree{
		`C:\Program Files\Common Files\system\ado\msado15.dll`:                1_000_000,
		`C:\Program Files\Windows Defender\MsMpEng.exe`:                       130_000,
		`C:\Program Files (x86)\`:                                             0,
		`C:\ProgramData\Microsoft\Windows\WER\ReportQueue\`:                   0,
		`C:\ProgramData\Locked\secret.bin`:                                    10,
		`C:\Users\ops\AppData\Local\Temp\`:                                    0,
		`C:\Users\ops\AppData\Local\Microsoft\Windows\INetCache\IE\`:          0,
		`C:\Users\ops\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\`: 0,
		`C:\Users\ops\Documents\notes.txt`:                                    2_048,
		`C:\Users\Public\Desktop\`:                                            0,
	}
	before := Tree{
		`C:\Program Files\Contoso\old\upd.exe`:                              410_112,
		`C:\Program Files\Contoso\old\upd.log`:                              8_192,
		`C:\Users\ops\AppData\Local\Contoso\WidgetUpdater\updater.exe`:      210_000,
		`C:\Users\ops\AppData\Local\Contoso\WidgetUpdater\logs\2026-04.log`: 4_096,
	}
	after := Tree{
		`C:\Program Files\Contoso\Widget\widget.exe`:                                                           5_242_880,
		`C:\Program Files\Contoso\Widget\tray.exe`:                                                             1_048_576,
		`C:\Program Files\Contoso\Widget\widgetsvc.exe`:                                                        2_097_152,
		`C:\Program Files\Contoso\Widget\core.dll`:                                                             3_145_728,
		`C:\Program Files\Contoso\Widget\plugins\pdf\pdf.dll`:                                                  786_432,
		`C:\Program Files\Contoso\Widget\plugins\csv\csv.dll`:                                                  131_072,
		`C:\Program Files\Contoso\Widget\locales\de-DE.json`:                                                   40_960,
		`C:\Program Files\Contoso\Widget\locales\en-US.json`:                                                   38_912,
		`C:\ProgramData\Contoso\Widget\config.json`:                                                            1_024,
		`C:\ProgramData\Contoso\Widget\cache\`:                                                                 0,
		`C:\ProgramData\Package Cache\{0F6A1C34-6B1E-4E58-9C1D-2A51D8C1A001}v2.1.0\widget.msi`:                 14_680_064,
		`C:\Users\ops\AppData\Roaming\Contoso\Widget\settings.json`:                                            512,
		`C:\Users\ops\AppData\Local\Contoso\Widget\Logs\install.log`:                                           65_536,
		`C:\Users\ops\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Contoso Widget\Contoso Widget.lnk`: 2_150,
		`C:\Users\ops\AppData\Local\Temp\{8B2F7C11-3E5D-4A90-B6C2-7D1E9F0A4C55}\setup.tmp`:                     9_437_184,
		`C:\Users\ops\AppData\Local\Temp\{8B2F7C11-3E5D-4A90-B6C2-7D1E9F0A4C55}\widget.msi`:                    14_680_064,
		`C:\Config.Msi\`: 0,
		`C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_widget.exe_1f\Report.wer`: 12_000,
		`C:\Users\ops\AppData\Local\Microsoft\Windows\INetCache\IE\K3J9X2QZ\`:                  0,
	}
	links := []string{`C:\Users\ops\Application Data`}
	denied := []string{`C:\ProgramData\Locked`}
	return Scenario{Before: New(merge(common, before), links, denied), After: New(merge(common, after), links, denied)}
}

func merge(ts ...Tree) Tree {
	out := Tree{}
	for _, t := range ts {
		for k, v := range t {
			out[k] = v
		}
	}
	return out
}
