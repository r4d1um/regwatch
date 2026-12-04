// SPDX-License-Identifier: MIT

package report

import (
	"regexp"
	"strings"

	"github.com/r4d1um/regwatch/internal/hive"
	"github.com/r4d1um/regwatch/internal/hivediff"
)

// Environment variable scopes.
const (
	EnvMachine = "machine"
	EnvUser    = "user"
)

// EnvChange is a persistent environment variable that the session added,
// deleted or changed. Windows keeps them as registry values, so every
// EnvChange is also in Changes; this is the same change read as a variable.
// Values are raw: %VAR% references are not expanded.
type EnvChange struct {
	Kind  hivediff.Kind `json:"kind"`  // value_added, value_deleted, value_changed
	Scope string        `json:"scope"` // machine or user
	SID   string        `json:"sid,omitempty"`
	Key   string        `json:"key"`
	Name  string        `json:"name"`
	Old   *EnvValue     `json:"old,omitempty"`
	New   *EnvValue     `json:"new,omitempty"`
	// List is true for a list variable (PATH, PATHEXT, PSModulePath, or any
	// value containing ';'); EntriesAdded/EntriesRemoved then compare the
	// entries case-insensitively, ignoring empty ones and trailing '\'.
	List           bool     `json:"list,omitempty"`
	EntriesAdded   []string `json:"entries_added,omitempty"`
	EntriesRemoved []string `json:"entries_removed,omitempty"`
	// Reordered: same entries, different order (matters for PATH lookups).
	Reordered bool     `json:"reordered,omitempty"`
	Writers   []Writer `json:"writers,omitempty"` // from the registry log
}

// EnvValue is the data of one variable.
type EnvValue struct {
	Type string `json:"type"` // REG_SZ, or REG_EXPAND_SZ when it contains %VAR% to expand
	Text string `json:"text"`
}

var (
	machineEnvKey = regexp.MustCompile(`(?i)^HKLM\\SYSTEM\\(ControlSet\d+|CurrentControlSet)\\Control\\Session Manager\\Environment$`)
	userEnvKey    = regexp.MustCompile(`(?i)^(HKU\\([^\\]+)|HKCU)\\Environment$`)
	listNames     = map[string]bool{"PATH": true, "PATHEXT": true, "PSMODULEPATH": true, "CLASSPATH": true,
		"INCLUDE": true, "LIB": true, "LIBPATH": true, "PYTHONPATH": true}
)

// envScope tells whether key holds environment variables.
func envScope(key string) (scope, sid string, ok bool) {
	if machineEnvKey.MatchString(key) {
		return EnvMachine, "", true
	}
	if m := userEnvKey.FindStringSubmatch(key); m != nil && !strings.HasSuffix(strings.ToUpper(m[2]), "_CLASSES") {
		return EnvUser, m[2], true
	}
	return "", "", false
}

// EnvChanges picks the environment variable changes out of cs. Nested
// values count too (an Environment key that was added or deleted as a whole).
func EnvChanges(cs []Change) []EnvChange {
	var out []EnvChange
	for _, c := range cs {
		if c.Value == nil || *c.Value == "" {
			continue // key changes and default values are not variables
		}
		scope, sid, ok := envScope(c.Key)
		if !ok {
			continue
		}
		e := EnvChange{Kind: c.Kind, Scope: scope, SID: sid, Key: c.Key, Name: *c.Value,
			Old: envValue(c.Old), New: envValue(c.New), Writers: c.Writers}
		e.List = listNames[strings.ToUpper(e.Name)] || hasSemicolon(e.Old) || hasSemicolon(e.New)
		if e.List {
			e.EntriesAdded, e.EntriesRemoved, e.Reordered = compareEntries(text(e.Old), text(e.New))
		}
		out = append(out, e)
	}
	return out
}

func envValue(d *Data) *EnvValue {
	if d == nil {
		return nil
	}
	s := d.Display
	if d.TypeCode == hive.RegSZ || d.TypeCode == hive.RegExpandSZ {
		s, _ = hive.DecodeString(d.Raw) // Display is fine too, but never cut
	}
	return &EnvValue{Type: d.Type, Text: s}
}

func text(v *EnvValue) string {
	if v == nil {
		return ""
	}
	return v.Text
}

func hasSemicolon(v *EnvValue) bool { return v != nil && strings.Contains(v.Text, ";") }

// entryKey normalizes a list entry for comparing: Windows treats
// C:\Tools and c:\tools\ as the same folder.
func entryKey(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 3 { // keep "C:\" as it is
		s = strings.TrimRight(s, `\`)
	}
	return strings.ToUpper(s)
}

func entries(s string) (list []string, keys []string) {
	for _, e := range strings.Split(s, ";") {
		if k := entryKey(e); k != "" {
			list, keys = append(list, strings.TrimSpace(e)), append(keys, k)
		}
	}
	return list, keys
}

// compareEntries lists the entries only in after (added) and only in
// before (removed), each in its own order. reordered is set when the
// entries both sides share are in a different order.
func compareEntries(before, after string) (added, removed []string, reordered bool) {
	bl, bk := entries(before)
	al, ak := entries(after)
	inB, inA := map[string]bool{}, map[string]bool{}
	for _, k := range bk {
		inB[k] = true
	}
	for _, k := range ak {
		inA[k] = true
	}
	var commonB, commonA []string
	for i, k := range bk {
		if inA[k] {
			commonB = append(commonB, k)
		} else {
			removed = append(removed, bl[i])
		}
	}
	for i, k := range ak {
		if inB[k] {
			commonA = append(commonA, k)
		} else {
			added = append(added, al[i])
		}
	}
	return added, removed, before != "" && after != "" && strings.Join(dedup(commonB), ";") != strings.Join(dedup(commonA), ";")
}

// dedup keeps the first occurrence; a duplicate entry changes nothing.
func dedup(keys []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range keys {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}
