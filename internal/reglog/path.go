// SPDX-License-Identifier: MIT

package reglog

import (
	"strings"
)

// Kernel paths look like \REGISTRY\MACHINE\SOFTWARE\Contoso; the reports use
// the mount names of the snapshots (HKLM\SOFTWARE\Contoso, HKU\<sid>,
// HKU\<sid>_Classes).

// isAbs reports whether a name from an event is a full kernel path. Events
// write it with or without the leading backslash.
func isAbs(name string) bool {
	return hasPrefixFold(strings.TrimLeft(name, `\`), `REGISTRY\`) || strings.EqualFold(strings.TrimLeft(name, `\`), "REGISTRY")
}

// normalize turns a kernel path into report form. Relative names are only
// cleaned (no empty components, no leading or trailing backslash).
func normalize(name string) string {
	p := clean(name)
	switch {
	case hasPrefixComp(p, `REGISTRY\MACHINE`):
		p = "HKLM" + p[len(`REGISTRY\MACHINE`):]
	case hasPrefixComp(p, `REGISTRY\USER`):
		p = "HKU" + p[len(`REGISTRY\USER`):]
		// HKU\<sid>\Software\Classes is a link to the <sid>_Classes hive,
		// which is where the snapshot sees the change.
		parts := strings.SplitN(p, `\`, 5)
		if len(parts) >= 4 && strings.EqualFold(parts[2], "Software") && strings.EqualFold(parts[3], "Classes") {
			p = `HKU\` + parts[1] + "_Classes"
			if len(parts) == 5 {
				p += `\` + parts[4]
			}
		}
	}
	return p
}

// clean drops empty path components.
func clean(name string) string {
	if !strings.Contains(name, `\\`) && !strings.HasPrefix(name, `\`) && !strings.HasSuffix(name, `\`) {
		return name
	}
	parts := strings.Split(name, `\`)
	out := parts[:0]
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, `\`)
}

// join appends a relative name to a base path.
func join(base, rel string) string {
	rel = clean(rel)
	switch {
	case rel == "":
		return base
	case base == "":
		return rel
	}
	return base + `\` + rel
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// hasPrefixComp is hasPrefixFold on whole path components.
func hasPrefixComp(s, prefix string) bool {
	return hasPrefixFold(s, prefix) && (len(s) == len(prefix) || s[len(prefix)] == '\\')
}

// hasSuffixComp reports whether path ends with the components of tail,
// case-insensitively (Windows matches key names that way).
func hasSuffixComp(path, tail string) bool {
	if len(tail) > len(path) || tail == "" {
		return false
	}
	if !strings.EqualFold(path[len(path)-len(tail):], tail) {
		return false
	}
	return len(path) == len(tail) || path[len(path)-len(tail)-1] == '\\'
}

// lastComp is the last component of a key path, folded for indexing.
func lastComp(path string) string {
	if i := strings.LastIndexByte(path, '\\'); i >= 0 {
		path = path[i+1:]
	}
	return strings.ToUpper(path)
}
