// SPDX-License-Identifier: MIT

// Package reports lists the report directories the service has written and
// deletes the ones older than the retention period.
package reports

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/r4d1um/regwatch/internal/hivediff"
)

// Entry is the summary of one report, for the list in the UI.
type Entry struct {
	ID       string           `json:"id"`
	Rule     string           `json:"rule,omitempty"`
	Started  time.Time        `json:"started"`
	Ended    time.Time        `json:"ended"`
	Root     string           `json:"root,omitempty"` // image of the first process
	Summary  hivediff.Summary `json:"summary"`
	Changes  int              `json:"changes"`
	Filtered int              `json:"filtered"`
	Warnings int              `json:"warnings"`
	// Folders is set when the session listed folders.
	Folders *FolderCount `json:"folders,omitempty"`
}

// FolderCount counts the folder changes of a report (noise left out).
type FolderCount struct {
	Added   int `json:"added"`
	Deleted int `json:"deleted"`
}

// head is the part of report.json the list needs.
type head struct {
	Session struct {
		ID        string    `json:"id"`
		Rule      string    `json:"rule"`
		Started   time.Time `json:"started"`
		Ended     time.Time `json:"ended"`
		Processes []struct {
			Image string `json:"image"`
		} `json:"processes"`
	} `json:"session"`
	Summary  hivediff.Summary  `json:"summary"`
	Filtered int               `json:"filtered_count"`
	Changes  []json.RawMessage `json:"changes"`
	Warnings []string          `json:"warnings"`
	Folders  *struct {
		Changes []struct {
			Kind string `json:"kind"`
		} `json:"changes"`
	} `json:"folders"`
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// ValidID reports whether id can name a report directory (no separators,
// no "..").
func ValidID(id string) bool { return idRE.MatchString(id) && id != "." && !containsDotDot(id) }

func containsDotDot(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '.' && s[i+1] == '.' {
			return true
		}
	}
	return false
}

// List returns the complete reports in dir (those with a report.json),
// newest first. Unreadable reports are skipped and named in bad.
func List(dir string) (list []Entry, bad []string, err error) {
	des, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, de := range des {
		if !de.IsDir() || !ValidID(de.Name()) {
			continue
		}
		e, err := Read(dir, de.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue // still being written, or not a report
		}
		if err != nil {
			bad = append(bad, de.Name())
			continue
		}
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].Started.Equal(list[j].Started) {
			return list[i].Started.After(list[j].Started)
		}
		return list[i].ID > list[j].ID
	})
	return list, bad, nil
}

// Read returns the summary of the report dir/id.
func Read(dir, id string) (Entry, error) {
	if !ValidID(id) {
		return Entry{}, os.ErrNotExist
	}
	b, err := os.ReadFile(filepath.Join(dir, id, "report.json"))
	if err != nil {
		return Entry{}, err
	}
	var h head
	if err := json.Unmarshal(b, &h); err != nil {
		return Entry{}, err
	}
	e := Entry{ID: id, Rule: h.Session.Rule, Started: h.Session.Started, Ended: h.Session.Ended,
		Summary: h.Summary, Changes: len(h.Changes), Filtered: h.Filtered, Warnings: len(h.Warnings)}
	if len(h.Session.Processes) > 0 {
		e.Root = h.Session.Processes[0].Image
	}
	if h.Folders != nil {
		e.Folders = &FolderCount{}
		for _, c := range h.Folders.Changes {
			switch c.Kind {
			case "folder_added":
				e.Folders.Added++
			case "folder_deleted":
				e.Folders.Deleted++
			}
		}
	}
	return e, nil
}

// Prune deletes reports that ended more than keep before now. keep <= 0
// keeps everything. Incomplete directories (no report.json) are left alone.
// It returns the deleted IDs.
func Prune(dir string, keep time.Duration, now time.Time) ([]string, error) {
	if keep <= 0 {
		return nil, nil
	}
	list, _, err := List(dir)
	if err != nil {
		return nil, err
	}
	cutoff := now.Add(-keep)
	var gone []string
	for _, e := range list {
		end := e.Ended
		if end.IsZero() {
			end = e.Started
		}
		if end.IsZero() || !end.Before(cutoff) {
			continue
		}
		// report.json first: a half-deleted directory is no longer listed.
		if err := os.Remove(filepath.Join(dir, e.ID, "report.json")); err != nil {
			return gone, err
		}
		if err := os.RemoveAll(filepath.Join(dir, e.ID)); err != nil {
			return gone, err
		}
		gone = append(gone, e.ID)
	}
	return gone, nil
}
