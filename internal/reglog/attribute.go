// SPDX-License-Identifier: MIT

package reglog

import (
	"sort"
	"strings"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/hivediff"
	"github.com/r4d1um/regwatch/internal/report"
)

// MaxUnmatched caps the writes listed as leaving no change.
const MaxUnmatched = 500

// Attribute fills Writers of every change (kept and noise) from the writes
// in res and sets r.RegistryLog. A change matches a write of the same kind
// (key added - created key, key deleted - deleted key, value added or
// changed - set value, value deleted - deleted value) on the same key and,
// for values, the same value name. A write with only the trailing part of
// its key path matches every change whose key ends with that part.
func Attribute(r *report.Report, res Result) {
	idx := map[string][]int{}
	for i, w := range res.Writes {
		if w.Key == "" {
			continue
		}
		k := indexKey(w.Op, w.Key, w.Value)
		idx[k] = append(idx[k], i)
	}
	used := make([]bool, len(res.Writes))
	for _, list := range [][]report.Change{r.Changes, r.Noise} {
		for ci := range list {
			c := &list[ci]
			op, ok := opFor(c.Kind)
			if !ok {
				continue
			}
			value := ""
			if c.Value != nil {
				value = *c.Value
			}
			c.Writers = nil
			for _, wi := range idx[indexKey(op, c.Key, value)] {
				w := res.Writes[wi]
				exact := !w.Partial && strings.EqualFold(w.Key, c.Key)
				if !exact && !(w.Partial && hasSuffixComp(c.Key, w.Key)) {
					continue
				}
				used[wi] = true
				c.Writers = addWriter(c.Writers, w, !exact, r.Session)
			}
		}
	}

	log := &report.RegistryLog{Events: res.Stats.Events, WatchedEvents: res.Stats.Watched, Writes: res.Stats.Writes,
		Unresolved: res.Stats.Unresolved, Dropped: res.Stats.Dropped, EventsLost: res.Stats.EventsLost,
		BuffersLost: res.Stats.BuffersLost}
	for i, w := range res.Writes {
		if used[i] {
			log.Attributed++
			continue
		}
		if len(log.Unmatched) < MaxUnmatched {
			rw := report.Write{Time: w.Time.UTC(), PID: w.PID, Op: w.Op.String(), Key: w.Key, Partial: w.Partial}
			if w.Op == etw.RegSetValue || w.Op == etw.RegDeleteValue {
				v := w.Value
				rw.Value = &v
			}
			log.Unmatched = append(log.Unmatched, rw)
		}
	}
	r.RegistryLog = log
	r.Environment = report.EnvChanges(r.Changes) // picks up the writers
}

// indexKey groups writes and changes that can match: same operation, same
// value name and same last key component.
func indexKey(op etw.RegOp, key, value string) string {
	return op.String() + "|" + strings.ToUpper(value) + "|" + lastComp(key)
}

func addWriter(ws []report.Writer, w Write, partial bool, s report.Session) []report.Writer {
	for i := range ws {
		if ws[i].PID == w.PID {
			ws[i].Count++
			ws[i].Partial = ws[i].Partial && partial
			return ws
		}
	}
	ws = append(ws, report.Writer{PID: w.PID, Image: s.ImageAt(w.PID, w.Time), Count: 1, Partial: partial})
	sort.Slice(ws, func(i, j int) bool { return ws[i].PID < ws[j].PID })
	return ws
}

func opFor(k hivediff.Kind) (etw.RegOp, bool) {
	switch k {
	case hivediff.KeyAdded:
		return etw.RegCreateKey, true
	case hivediff.KeyDeleted:
		return etw.RegDeleteKey, true
	case hivediff.ValueAdded, hivediff.ValueChanged:
		return etw.RegSetValue, true
	case hivediff.ValueDeleted:
		return etw.RegDeleteValue, true
	}
	return 0, false
}
