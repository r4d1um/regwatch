// SPDX-License-Identifier: MIT

// Package report turns a diff into the outputs a user reads or applies:
// a JSON document (stable contract for other tools), a self-contained HTML
// page and an undo .reg file.
package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/r4d1um/regwatch/internal/hive"
	"github.com/r4d1um/regwatch/internal/hivediff"
	"github.com/r4d1um/regwatch/internal/pidwin"
)

// Schema is the JSON report version. Fields are only ever added; a rename or
// a change of meaning bumps it.
const Schema = 1

// Report is the complete result of one monitored session.
type Report struct {
	Schema   int              `json:"schema"`
	Tool     string           `json:"tool"`
	Version  string           `json:"version"`
	Created  time.Time        `json:"created"`
	Session  Session          `json:"session"`
	Hives    []Hive           `json:"hives"`
	Summary  hivediff.Summary `json:"summary"`
	Filtered int              `json:"filtered_count"`
	Changes  []Change         `json:"changes"`
	Noise    []Change         `json:"noise"`
	Warnings []string         `json:"warnings,omitempty"`
	// RegistryLog is set when the optional registry event log ran.
	RegistryLog *RegistryLog `json:"registry_log,omitempty"`
	// Environment lists the persistent environment variables among Changes
	// (machine: Session Manager\Environment, user: HKU\<SID>\Environment).
	Environment []EnvChange `json:"environment,omitempty"`
	// Folders is set when the folder listing ran.
	Folders *Folders `json:"folders,omitempty"`
}

// Folders lists the folders the session created or deleted, from a listing
// of all folders below Roots before and after the session.
type Folders struct {
	Roots   []string      `json:"roots"`
	Exclude []string      `json:"exclude,omitempty"`
	Before  FolderListing `json:"before"`
	After   FolderListing `json:"after"`
	// Incomplete: the second listing hit the time limit, so Changes may
	// miss new folders and deleted folders are not listed.
	Incomplete bool           `json:"incomplete,omitempty"`
	Changes    []FolderChange `json:"changes"`
	Noise      []FolderChange `json:"noise"`
	// Log is set when the optional folder event log ran.
	Log *FolderLog `json:"log,omitempty"`
}

// FolderListing describes one listing.
type FolderListing struct {
	Dirs         int      `json:"dirs"`
	Denied       int      `json:"denied"` // folders that could not be read; not compared
	DeniedSample []string `json:"denied_sample,omitempty"`
	Seconds      float64  `json:"seconds"`
}

// Folder change kinds.
const (
	FolderAdded   = "folder_added"
	FolderDeleted = "folder_deleted"
)

// FolderChange is a new or deleted folder, topmost only.
type FolderChange struct {
	Kind  string `json:"kind"`
	Path  string `json:"path"`
	Files int    `json:"files"` // files inside, all levels (new folders only)
	Dirs  int    `json:"dirs"`  // folders inside, all levels
	Bytes int64  `json:"bytes"` // new folders only
	Noise string `json:"noise_rule,omitempty"`
	// Creators are the session processes that created the folder, from the
	// folder log (new folders only). Partial: the process only created
	// folders inside it; the folder itself was there when the log started
	// or was created by a process outside the session.
	Creators []Writer `json:"creators,omitempty"`
}

// FolderLog summarizes the file events (ETW Microsoft-Windows-Kernel-File)
// used to say which process created each new folder. It is a hint: the
// listings stay the source of truth.
type FolderLog struct {
	Events      uint64 `json:"events"`       // file events seen, all processes
	DirCreates  uint64 `json:"dir_creates"`  // folder create requests, all processes
	Created     uint64 `json:"created"`      // new folders, all processes
	Watched     int    `json:"watched"`      // new folders of session processes
	Attributed  int    `json:"attributed"`   // ... that are a listed new folder
	Inside      int    `json:"inside"`       // ... inside a listed new folder
	Dropped     int    `json:"dropped"`      // beyond the log limit
	EventsLost  uint32 `json:"events_lost"`  // events the trace session lost
	BuffersLost uint32 `json:"buffers_lost"` // real-time buffers lost
	// Unmatched are new folders of session processes that are not a listed
	// new folder or inside one: created and removed again, outside the
	// listed roots, excluded. Capped.
	Unmatched []FolderCreate `json:"unmatched,omitempty"`
}

// FolderCreate is one folder a session process created.
type FolderCreate struct {
	Time time.Time `json:"time"`
	PID  uint32    `json:"pid"`
	Path string    `json:"path"`
}

// CleanupFolders returns the new folders a cleanup would remove: kept
// (not noise) added folders.
func (r *Report) CleanupFolders() []FolderChange {
	if r.Folders == nil {
		return nil
	}
	var out []FolderChange
	for _, c := range r.Folders.Changes {
		if c.Kind == FolderAdded {
			out = append(out, c)
		}
	}
	return out
}

// RegistryLog summarizes the registry events (ETW
// Microsoft-Windows-Kernel-Registry) used to say which process wrote each
// change. It is a hint: the snapshots stay the source of truth.
type RegistryLog struct {
	Events        uint64 `json:"events"`         // registry events seen, all processes
	WatchedEvents uint64 `json:"watched_events"` // events of session processes
	Writes        int    `json:"writes"`         // successful writes by session processes
	Attributed    int    `json:"attributed"`     // writes matched to a listed change
	Unresolved    int    `json:"unresolved"`     // writes whose key could not be named
	Dropped       int    `json:"dropped"`        // writes beyond the log limit
	EventsLost    uint32 `json:"events_lost"`    // events the trace session lost
	BuffersLost   uint32 `json:"buffers_lost"`   // real-time buffers lost
	// Unmatched are writes that left no listed change: a value rewritten
	// with the same data, a key outside the compared hives, a key created
	// and deleted again. Capped.
	Unmatched []Write `json:"unmatched_writes,omitempty"`
}

// Write is one registry write of a session process.
type Write struct {
	Time  time.Time `json:"time"`
	PID   uint32    `json:"pid"`
	Op    string    `json:"op"` // create_key, delete_key, set_value, delete_value
	Key   string    `json:"key"`
	Value *string   `json:"value,omitempty"`
	// Partial: only the trailing part of the key path is known (the handle
	// it was written through was opened before the log started).
	Partial bool `json:"partial,omitempty"`
}

// Writer is a process that made a change, according to the registry log.
type Writer struct {
	PID   uint32 `json:"pid"`
	Image string `json:"image,omitempty"`
	Count int    `json:"count"` // matching writes
	// Partial: matched by the trailing part of the key path only.
	Partial bool `json:"partial,omitempty"`
}

// Session describes what triggered the snapshots and which processes ran.
type Session struct {
	ID        string    `json:"id"`
	Rule      string    `json:"rule,omitempty"`
	Started   time.Time `json:"started"`
	Ended     time.Time `json:"ended"`
	Processes []Process `json:"processes,omitempty"`
}

// ImageAt returns the image of the session process with pid that ran at t
// (or, failing that, of any process with pid; "" when none).
func (s Session) ImageAt(pid uint32, t time.Time) string {
	image := ""
	for _, p := range s.Processes {
		if p.PID != pid {
			continue
		}
		if !p.Started.After(t.Add(pidwin.Slack)) && (p.Exited.IsZero() || !p.Exited.Before(t.Add(-pidwin.Slack))) {
			return p.Image
		}
		image = p.Image
	}
	return image
}

// Process is one process of the monitored tree.
type Process struct {
	PID         uint32    `json:"pid"`
	ParentPID   uint32    `json:"parent_pid"`
	Image       string    `json:"image"`
	CommandLine string    `json:"command_line,omitempty"`
	Started     time.Time `json:"started"`
	Exited      time.Time `json:"exited,omitempty"`
	Joined      string    `json:"joined,omitempty"` // why it belongs to the session
}

// Hive names one compared hive pair.
type Hive struct {
	Mount  string `json:"mount"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// Change is the JSON form of hivediff.Change.
type Change struct {
	Kind      hivediff.Kind `json:"kind"`
	Key       string        `json:"key"`
	Value     *string       `json:"value,omitempty"` // nil for key changes, "" = default value
	Nested    bool          `json:"nested,omitempty"`
	LastWrite time.Time     `json:"last_write,omitempty"`
	Old       *Data         `json:"old,omitempty"`
	New       *Data         `json:"new,omitempty"`
	Noise     string        `json:"noise_rule,omitempty"`
	Writers   []Writer      `json:"writers,omitempty"` // from the registry log
}

// Data is a value payload; Raw is base64 in JSON.
type Data struct {
	Type     string `json:"type"`
	TypeCode uint32 `json:"type_code"`
	Display  string `json:"display"`
	Raw      []byte `json:"raw"`
}

// New builds a report from kept and filtered changes.
func New(version string, s Session, hives []Hive, kept, noise []hivediff.Change) *Report {
	r := &Report{
		Schema: Schema, Tool: "regwatch", Version: version, Created: time.Now().UTC(),
		Session: s, Hives: hives, Summary: hivediff.Summarize(kept), Filtered: len(noise),
		Changes: convert(kept), Noise: convert(noise),
	}
	r.Environment = EnvChanges(r.Changes)
	return r
}

func convert(cs []hivediff.Change) []Change {
	out := make([]Change, 0, len(cs))
	for _, c := range cs {
		jc := Change{Kind: c.Kind, Key: c.Key, Nested: c.Nested, LastWrite: c.LastWrite.UTC(),
			Old: data(c.Old), New: data(c.New), Noise: c.Noise}
		if c.IsValue() {
			name := c.ValueName
			jc.Value = &name
		}
		out = append(out, jc)
	}
	return out
}

func data(v *hivediff.Value) *Data {
	if v == nil {
		return nil
	}
	return &Data{Type: hive.TypeName(v.Type), TypeCode: v.Type, Display: hive.Display(v.Type, v.Data, 256), Raw: v.Data}
}

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// toDiff converts report changes back, so the undo file can be rebuilt from a
// saved JSON report.
func (c Change) toDiff() hivediff.Change {
	d := hivediff.Change{Kind: c.Kind, Key: c.Key, Nested: c.Nested, LastWrite: c.LastWrite, Noise: c.Noise}
	if c.Value != nil {
		d.ValueName = *c.Value
	}
	if c.Old != nil {
		d.Old = &hivediff.Value{Type: c.Old.TypeCode, Data: c.Old.Raw}
	}
	if c.New != nil {
		d.New = &hivediff.Value{Type: c.New.TypeCode, Data: c.New.Raw}
	}
	return d
}

// DiffChanges returns the kept changes in diff form.
func (r *Report) DiffChanges() []hivediff.Change {
	out := make([]hivediff.Change, len(r.Changes))
	for i, c := range r.Changes {
		out[i] = c.toDiff()
	}
	return out
}
