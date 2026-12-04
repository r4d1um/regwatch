// SPDX-License-Identifier: MIT

package folders

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/r4d1um/regwatch/internal/glob"
)

// Rule marks folders that Windows itself creates or removes while an
// install runs. Like registry noise, matching folders are listed apart in
// the report, never dropped, and never cleaned up.
//
// Path is a glob pattern (see package glob, "?:" matches any drive) and may
// use %VARIABLES%. A pattern ending in "\**" also matches the folder itself.
type Rule struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// Defaults returns the initial folder noise rules.
func Defaults() []Rule {
	return []Rule{
		{Name: "msi-rollback", Path: `?:\Config.Msi`},
		{Name: "error-reporting", Path: `?:\ProgramData\Microsoft\Windows\WER\**`},
		{Name: "defender", Path: `?:\ProgramData\Microsoft\Windows Defender\**`},
		{Name: "search-index", Path: `?:\ProgramData\Microsoft\Search\**`},
		{Name: "user-shell-caches", Path: `?:\Users\*\AppData\Local\Microsoft\Windows\**`},
		{Name: "store-app-data", Path: `?:\Users\*\AppData\Local\Packages\**`},
		{Name: "crash-dumps", Path: `?:\Users\*\AppData\Local\CrashDumps`},
	}
}

// DefaultRoots and DefaultExclude are the initial scan settings: the places
// installers write to (program folders, ProgramData, the user profiles) in
// full, and only the top level of the system drive, so a new C:\Tool is
// still found without listing the rest of the drive. A root ending in "\*"
// lists only the folders directly in it (see Config).
var (
	DefaultRoots = []string{
		`%SystemDrive%\*`,
		`%ProgramFiles%`,
		`%ProgramFiles(x86)%`,
		`%ProgramData%`,
		`%SystemDrive%\Users`,
	}
	DefaultExclude = []string{
		`%SystemRoot%`,
		`?:\$Recycle.Bin`,
		`?:\System Volume Information`,
		`?:\$WinREAgent`,
		`?:\Recovery`,
	}
)

// Filter is a compiled rule set.
type Filter struct {
	rules []Rule
	pats  []glob.Pattern
}

// NewFilter compiles rules after expanding variables; it fails on an empty pattern.
func NewFilter(rules []Rule, getenv func(string) string) (*Filter, error) {
	f := &Filter{}
	for i, r := range rules {
		if strings.TrimSpace(r.Path) == "" {
			return nil, fmt.Errorf("folder noise rule %d (%q): empty path pattern", i+1, r.Name)
		}
		f.rules = append(f.rules, r)
		f.pats = append(f.pats, glob.Compile(Expand(r.Path, getenv)))
	}
	return f, nil
}

// Match returns the name of the first rule matching p.
func (f *Filter) Match(p string) (string, bool) {
	if f == nil {
		return "", false
	}
	for i, pat := range f.pats {
		if pat.Match(p) {
			return f.rules[i].Name, true
		}
	}
	return "", false
}

// Setup is a validated folder configuration for a session.
type Setup struct {
	Config Config
	Filter *Filter
	Limit  time.Duration // longest time one listing may take
	WarmUp time.Duration // how often to list in the background between sessions (0: never)
}

// SampleWindowsEnv sets SystemDrive, SystemRoot, ProgramData and the
// ProgramFiles variables when they are missing
// (demos and tests on other systems), so the default roots expand like on
// Windows.
func SampleWindowsEnv() {
	for k, v := range map[string]string{
		"SystemDrive": "C:", "SystemRoot": `C:\Windows`, "ProgramData": `C:\ProgramData`,
		"ProgramFiles": `C:\Program Files`, "ProgramFiles(x86)": `C:\Program Files (x86)`,
	} {
		if os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}
