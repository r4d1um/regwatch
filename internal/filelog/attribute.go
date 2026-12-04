// SPDX-License-Identifier: MIT

package filelog

import (
	"sort"
	"strings"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/report"
)

// MaxUnmatched caps the folders listed as not matching a new folder.
const MaxUnmatched = 500

// Attribute fills Creators of every new folder (kept and noise) from res and
// sets f.Log. A folder created at the listed path names its creators; when
// none did, processes that created folders inside it are listed as partial
// creators. Paths compare case-insensitively after canon (nil: as they
// are), which on Windows expands 8.3 short names: a listing root may be
// configured as C:\Users\RUNNER~1 while the log reports long names.
func Attribute(f *report.Folders, s report.Session, res Result, canon func(string) string) {
	if canon == nil {
		canon = func(p string) string { return p }
	}
	key := func(p string) string { return strings.ToUpper(strings.TrimRight(canon(p), `\`)) }
	byPath := map[string]*target{}
	for _, list := range [][]report.FolderChange{f.Changes, f.Noise} {
		for i := range list {
			c := &list[i]
			c.Creators = nil
			if c.Kind == report.FolderAdded {
				byPath[key(c.Path)] = &target{c: c}
			}
		}
	}
	log := &report.FolderLog{Events: res.Stats.Events, DirCreates: res.Stats.DirCreates, Created: res.Stats.Created,
		Watched: res.Stats.Watched, Dropped: res.Stats.Dropped, EventsLost: res.Stats.EventsLost,
		BuffersLost: res.Stats.BuffersLost}
	for _, d := range res.Creates {
		p := key(d.Path)
		if t, ok := byPath[p]; ok {
			t.exact = addCreator(t.exact, d, false, s)
			log.Attributed++
			continue
		}
		if t := parentIn(byPath, p); t != nil {
			t.partial = addCreator(t.partial, d, true, s)
			log.Inside++
			continue
		}
		if len(log.Unmatched) < MaxUnmatched {
			log.Unmatched = append(log.Unmatched, report.FolderCreate{Time: d.Time.UTC(), PID: d.PID, Path: d.Path})
		}
	}
	for _, t := range byPath {
		if len(t.exact) > 0 {
			t.c.Creators = t.exact
		} else {
			t.c.Creators = t.partial
		}
	}
	f.Log = log
}

type target struct {
	c       *report.FolderChange
	exact   []report.Writer
	partial []report.Writer
}

// parentIn finds the nearest listed new folder above p (upper case).
func parentIn(byPath map[string]*target, p string) *target {
	for {
		i := strings.LastIndexByte(p, '\\')
		if i <= 0 {
			return nil
		}
		p = p[:i]
		if t, ok := byPath[p]; ok {
			return t
		}
	}
}

func addCreator(ws []report.Writer, d etw.DirCreated, partial bool, s report.Session) []report.Writer {
	for i := range ws {
		if ws[i].PID == d.PID {
			ws[i].Count++
			return ws
		}
	}
	ws = append(ws, report.Writer{PID: d.PID, Image: s.ImageAt(d.PID, d.Time), Count: 1, Partial: partial})
	sort.Slice(ws, func(i, j int) bool { return ws[i].PID < ws[j].PID })
	return ws
}
