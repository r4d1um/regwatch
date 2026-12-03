// SPDX-License-Identifier: MIT

// Package glob matches Windows paths (registry keys, file paths) against
// simple patterns, case-insensitively: in one segment "*" matches any run of
// characters and "?" one character; a whole segment "**" matches any number
// of segments, including none. There are no character classes, so "[" and
// "]" are literal, as they often appear in key names.
package glob

import "strings"

// Pattern is a compiled path pattern.
type Pattern struct {
	segs []string
}

// Compile splits a backslash-separated pattern.
func Compile(p string) Pattern {
	return Pattern{segs: strings.Split(strings.ToUpper(strings.Trim(p, `\`)), `\`)}
}

// Match reports whether the backslash-separated path matches.
func (p Pattern) Match(path string) bool {
	return match(p.segs, strings.Split(strings.ToUpper(strings.Trim(path, `\`)), `\`))
}

// MatchSegments matches already split, upper-case segments.
func (p Pattern) MatchSegments(segs []string) bool { return match(p.segs, segs) }

func match(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(segs); i++ {
			if match(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	return len(segs) > 0 && Segment(pat[0], segs[0]) && match(pat[1:], segs[1:])
}

// Segment matches one segment with * and ?; both inputs must have the same case.
func Segment(pat, s string) bool {
	p, t := []rune(pat), []rune(s)
	star, mark := -1, 0
	i, j := 0, 0
	for j < len(t) {
		switch {
		case i < len(p) && (p[i] == '?' || p[i] == t[j]):
			i++
			j++
		case i < len(p) && p[i] == '*':
			star, mark = i, j
			i++
		case star >= 0:
			i = star + 1
			mark++
			j = mark
		default:
			return false
		}
	}
	for i < len(p) && p[i] == '*' {
		i++
	}
	return i == len(p)
}
