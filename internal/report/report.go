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
}

// Session describes what triggered the snapshots and which processes ran.
type Session struct {
	ID        string    `json:"id"`
	Rule      string    `json:"rule,omitempty"`
	Started   time.Time `json:"started"`
	Ended     time.Time `json:"ended"`
	Processes []Process `json:"processes,omitempty"`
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
