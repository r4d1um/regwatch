// SPDX-License-Identifier: MIT

// Package noise decides which registry changes are background activity of
// Windows (caches, telemetry, timestamps) rather than effects of an install.
// Filtered changes are not dropped: the report lists them separately, so a
// rule that is too broad stays visible.
package noise

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/r4d1um/regwatch/internal/glob"
	"github.com/r4d1um/regwatch/internal/hivediff"
)

// Rule matches changes by key path and optionally by value name.
//
// Key is a backslash-separated pattern, matched case-insensitively. In one
// segment "*" matches any run of characters and "?" one character; a segment
// "**" matches any number of segments, including none. Root names may be
// written long or short (HKEY_LOCAL_MACHINE = HKLM, HKEY_USERS = HKU).
//
// Value, when set, is a pattern for the value name; the rule then only
// matches value changes. "(Default)" stands for the default value.
type Rule struct {
	Name  string `json:"name"`
	Key   string `json:"key"`
	Value string `json:"value,omitempty"`
}

// Filter is a compiled rule set.
type Filter struct {
	rules []compiled
}

type compiled struct {
	Rule
	key glob.Pattern
}

var roots = map[string]string{
	"HKEY_LOCAL_MACHINE":  "HKLM",
	"HKEY_USERS":          "HKU",
	"HKEY_CURRENT_USER":   "HKCU",
	"HKEY_CLASSES_ROOT":   "HKCR",
	"HKEY_CURRENT_CONFIG": "HKCC",
}

// Normalize returns the upper-case path with a short root name.
func Normalize(path string) string {
	p := strings.ToUpper(strings.Trim(path, `\`))
	first, rest, _ := strings.Cut(p, `\`)
	if short, ok := roots[first]; ok {
		first = short
	}
	if rest == "" {
		return first
	}
	return first + `\` + rest
}

// New compiles rules; it fails on an empty key pattern.
func New(rules []Rule) (*Filter, error) {
	f := &Filter{}
	for i, r := range rules {
		if strings.TrimSpace(r.Key) == "" {
			return nil, fmt.Errorf("noise rule %d (%q): empty key pattern", i+1, r.Name)
		}
		f.rules = append(f.rules, compiled{Rule: r, key: glob.Compile(Normalize(r.Key))})
	}
	return f, nil
}

// Load reads rules from a JSON file holding an array of Rule.
func Load(path string) ([]Rule, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rules []Rule
	if err := json.Unmarshal(b, &rules); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rules, nil
}

// Match returns the first rule matching the change.
func (f *Filter) Match(c hivediff.Change) (Rule, bool) {
	if f == nil {
		return Rule{}, false
	}
	key := strings.Split(Normalize(c.Key), `\`)
	for _, r := range f.rules {
		if r.Value != "" {
			if !c.IsValue() {
				continue
			}
			name := c.ValueName
			if name == "" {
				name = "(Default)"
			}
			if !glob.Segment(strings.ToUpper(r.Value), strings.ToUpper(name)) {
				continue
			}
		}
		if r.key.MatchSegments(key) {
			return r.Rule, true
		}
	}
	return Rule{}, false
}

// Split separates kept changes from noise and records the rule in Change.Noise.
// A change nested in an added or deleted key goes where its topmost key went,
// so a report never shows half of a new key.
func (f *Filter) Split(changes []hivediff.Change) (kept, filtered []hivediff.Change) {
	var topKey, topRule string
	topNoise := false
	for _, c := range changes {
		if c.Nested && topKey != "" && hasPrefixFold(c.Key, topKey) {
			if topNoise {
				c.Noise = topRule
				filtered = append(filtered, c)
			} else {
				kept = append(kept, c)
			}
			continue
		}
		topKey = ""
		r, hit := f.Match(c)
		if c.Kind == hivediff.KeyAdded || c.Kind == hivediff.KeyDeleted {
			topKey, topRule, topNoise = c.Key, r.Name, hit
		}
		if hit {
			c.Noise = r.Name
			filtered = append(filtered, c)
		} else {
			kept = append(kept, c)
		}
	}
	return kept, filtered
}

func hasPrefixFold(path, prefix string) bool {
	return len(path) >= len(prefix) && strings.EqualFold(path[:len(prefix)], prefix) &&
		(len(path) == len(prefix) || path[len(prefix)] == '\\')
}
