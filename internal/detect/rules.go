// SPDX-License-Identifier: MIT

// Package detect decides which process starts begin a monitored session and
// which processes belong to it. It is pure logic: process events come in,
// decisions come out, so every case is testable without Windows.
package detect

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/r4d1um/regwatch/internal/glob"
)

// Action says what a matching rule does.
type Action string

const (
	// Track starts a session (or joins the running one).
	Track Action = "track"
	// Join only adds the process to a running session, never starts one
	// (e.g. the Windows Installer service, which is not a child of the installer).
	Join Action = "join"
	// Ignore never starts a session and never joins one, not even as a child
	// (e.g. a browser an installer opens at the end).
	Ignore Action = "ignore"
)

// Rule matches a process start. Image is a path pattern (see package glob);
// a pattern without a backslash matches the file name only. CommandLine is an
// optional case-insensitive regular expression; Parent an optional image
// pattern for the parent process. Rules are checked in order; the first
// enabled match wins. Users manage them in the UI; any program can be
// watched, installers are just the default rule set.
type Rule struct {
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Action      Action `json:"action"`
	Image       string `json:"image"`
	CommandLine string `json:"command_line,omitempty"`
	Parent      string `json:"parent,omitempty"`
}

// Process is a started process as reported by ETW.
type Process struct {
	PID, PPID   uint32
	Image       string
	CommandLine string
	ParentImage string
}

type compiled struct {
	Rule
	image, parent         glob.Pattern
	imageName, parentName bool
	cmd                   *regexp.Regexp
}

// Matcher is a compiled rule list.
type Matcher struct {
	rules []compiled
}

// NewMatcher validates and compiles rules.
func NewMatcher(rules []Rule) (*Matcher, error) {
	m := &Matcher{}
	for i, r := range rules {
		if r.Image == "" {
			return nil, fmt.Errorf("rule %d (%q): image pattern is empty", i+1, r.Name)
		}
		switch r.Action {
		case Track, Join, Ignore:
		default:
			return nil, fmt.Errorf("rule %d (%q): unknown action %q", i+1, r.Name, r.Action)
		}
		c := compiled{Rule: r, image: glob.Compile(r.Image), imageName: !strings.Contains(r.Image, `\`)}
		if r.Parent != "" {
			c.parent, c.parentName = glob.Compile(r.Parent), !strings.Contains(r.Parent, `\`)
		}
		if r.CommandLine != "" {
			re, err := regexp.Compile("(?i)" + r.CommandLine)
			if err != nil {
				return nil, fmt.Errorf("rule %d (%q): %w", i+1, r.Name, err)
			}
			c.cmd = re
		}
		m.rules = append(m.rules, c)
	}
	return m, nil
}

func matchImage(p glob.Pattern, nameOnly bool, image string) bool {
	if nameOnly {
		if i := strings.LastIndexByte(image, '\\'); i >= 0 {
			image = image[i+1:]
		}
	}
	return p.Match(image)
}

// Match returns the first enabled rule matching p.
func (m *Matcher) Match(p Process) (Rule, bool) {
	for _, r := range m.rules {
		if !r.Enabled || !matchImage(r.image, r.imageName, p.Image) {
			continue
		}
		if r.cmd != nil && !r.cmd.MatchString(p.CommandLine) {
			continue
		}
		if r.Parent != "" && !matchImage(r.parent, r.parentName, p.ParentImage) {
			continue
		}
		return r.Rule, true
	}
	return Rule{}, false
}

// DefaultRules detect common installer technologies. Ignore rules come first
// so that Windows' own servicing and browsers never start or join a session.
func DefaultRules() []Rule {
	return []Rule{
		{Name: "windows-servicing", Enabled: true, Action: Ignore, Image: "TrustedInstaller.exe"},
		{Name: "windows-servicing-worker", Enabled: true, Action: Ignore, Image: "TiWorker.exe"},
		{Name: "windows-upgrade", Enabled: true, Action: Ignore, Image: "SetupHost.exe"},
		{Name: "windows-setup-platform", Enabled: true, Action: Ignore, Image: "SetupPlatform.exe"},
		{Name: "store-install-agent", Enabled: true, Action: Ignore, Image: "InstallAgent*.exe"},
		{Name: "browser-edge", Enabled: true, Action: Ignore, Image: "msedge.exe"},
		{Name: "browser-chrome", Enabled: true, Action: Ignore, Image: "chrome.exe"},
		{Name: "browser-firefox", Enabled: true, Action: Ignore, Image: "firefox.exe"},

		{Name: "msi-server", Enabled: true, Action: Join, Image: "msiexec.exe", CommandLine: `(^|\s)[/-]V(\s|$)`},
		{Name: "msi-install", Enabled: true, Action: Track, Image: "msiexec.exe",
			CommandLine: `(^|\s)[/-](i|package|x|uninstall|a|f|p|update)(\s|$|\{|")`},
		{Name: "winget", Enabled: true, Action: Track, Image: "winget.exe", CommandLine: `\b(install|upgrade|uninstall|remove)\b`},
		{Name: "setup-exe", Enabled: true, Action: Track, Image: "*setup*.exe"},
		{Name: "install-exe", Enabled: true, Action: Track, Image: "*install*.exe"},
		{Name: "inno-uninstaller", Enabled: true, Action: Track, Image: "unins???.exe"},
		{Name: "nsis-uninstaller", Enabled: true, Action: Track, Image: "Au_.exe"},
		{Name: "inno-setup-stub", Enabled: true, Action: Track, Image: `**\is-*.tmp\*.tmp`},
	}
}
