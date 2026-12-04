// SPDX-License-Identifier: MIT

// Package settings holds everything the user can change in the web UI:
// detection rules, noise rules, grace period, end mode, maximum duration,
// retention, whether raw snapshots are kept and whether the registry event
// log runs. The defaults in code are
// only the initial values; the saved file wins.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
	"github.com/r4d1um/regwatch/internal/noise"
)

// Schema is the settings file version. Fields are only added; a rename or a
// change of meaning bumps it.
const Schema = 1

// Limits for the numeric settings.
const (
	MaxGrace         = 10 * time.Minute
	MinMaxDuration   = time.Minute
	MaxMaxDuration   = 24 * time.Hour
	MaxRetentionDays = 3650
)

// Duration is a time.Duration written as text ("15s", "1h0m0s") in JSON.
type Duration time.Duration

// MarshalJSON writes the duration as text.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// String is time.Duration's text without zero tails: "1h", "2h30m", "90s"
// becomes "1m30s".
func (d Duration) String() string {
	s := time.Duration(d).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// UnmarshalJSON accepts text ("90s") or a number of nanoseconds.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v, err := time.ParseDuration(strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("bad duration %q (use e.g. 15s, 2m, 1h)", s)
		}
		*d = Duration(v)
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("bad duration %s", b)
	}
	*d = Duration(n)
	return nil
}

// Settings is the editable configuration.
type Settings struct {
	Schema        int            `json:"schema"`
	Grace         Duration       `json:"grace"`
	MaxDuration   Duration       `json:"max_duration"`
	EndWhen       detect.EndWhen `json:"end_when"`
	RetentionDays int            `json:"retention_days"` // 0 keeps reports forever
	KeepHives     bool           `json:"keep_hives"`
	// RegistryLog records registry events (ETW Kernel-Registry) during a
	// session to say which process wrote each change. Off by default: it
	// costs some CPU while a session runs.
	RegistryLog bool          `json:"registry_log"`
	Detection   []detect.Rule `json:"detection_rules"`
	Noise       []noise.Rule  `json:"noise_rules"`
}

// Defaults returns the initial settings.
func Defaults() Settings {
	c := detect.DefaultConfig()
	return Settings{
		Schema:        Schema,
		Grace:         Duration(c.Grace),
		MaxDuration:   Duration(c.MaxDuration),
		EndWhen:       c.EndWhen,
		RetentionDays: 90,
		Detection:     detect.DefaultRules(),
		Noise:         noise.Defaults(),
	}
}

// Config returns the tracker configuration.
func (s Settings) Config() detect.Config {
	return detect.Config{Grace: time.Duration(s.Grace), MaxDuration: time.Duration(s.MaxDuration), EndWhen: s.EndWhen}
}

// Retention is how long reports are kept; 0 means forever.
func (s Settings) Retention() time.Duration {
	return time.Duration(s.RetentionDays) * 24 * time.Hour
}

// Compiled is a validated rule set, ready for the tracker and the filter.
type Compiled struct {
	Matcher *detect.Matcher
	Filter  *noise.Filter
	Config  detect.Config
}

// FieldError names the setting that is wrong, so the UI can mark it.
type FieldError struct {
	Field string
	Msg   string
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Msg }

// Compile validates s and builds the matcher and the filter.
func (s Settings) Compile() (*Compiled, error) {
	switch {
	case s.Grace < 0 || time.Duration(s.Grace) > MaxGrace:
		return nil, &FieldError{"grace", fmt.Sprintf("must be between 0s and %s", MaxGrace)}
	case time.Duration(s.MaxDuration) < MinMaxDuration || time.Duration(s.MaxDuration) > MaxMaxDuration:
		return nil, &FieldError{"max_duration", fmt.Sprintf("must be between %s and %s", MinMaxDuration, MaxMaxDuration)}
	case s.EndWhen != detect.EndTree && s.EndWhen != detect.EndRoots:
		return nil, &FieldError{"end_when", fmt.Sprintf("must be %q or %q", detect.EndTree, detect.EndRoots)}
	case s.RetentionDays < 0 || s.RetentionDays > MaxRetentionDays:
		return nil, &FieldError{"retention_days", fmt.Sprintf("must be between 0 (keep forever) and %d", MaxRetentionDays)}
	}
	names := map[string]bool{}
	for i, r := range s.Detection {
		field := fmt.Sprintf("detection_rules[%d]", i)
		switch {
		case strings.TrimSpace(r.Name) == "":
			return nil, &FieldError{field, "name is empty"}
		case names[strings.ToLower(r.Name)]:
			return nil, &FieldError{field, fmt.Sprintf("name %q is used twice", r.Name)}
		case r.Action != detect.Track && r.Action != detect.Join && r.Action != detect.Ignore:
			return nil, &FieldError{field, fmt.Sprintf("action must be track, join or ignore, not %q", r.Action)}
		case strings.TrimSpace(r.Image) == "":
			return nil, &FieldError{field, "image pattern is empty"}
		}
		names[strings.ToLower(r.Name)] = true
	}
	m, err := detect.NewMatcher(s.Detection)
	if err != nil {
		return nil, &FieldError{"detection_rules", err.Error()}
	}
	for i, r := range s.Noise {
		if strings.TrimSpace(r.Name) == "" {
			return nil, &FieldError{fmt.Sprintf("noise_rules[%d]", i), "name is empty"}
		}
	}
	f, err := noise.New(s.Noise)
	if err != nil {
		return nil, &FieldError{"noise_rules", err.Error()}
	}
	return &Compiled{Matcher: m, Filter: f, Config: s.Config()}, nil
}

// Decode reads settings; fields missing in the input keep their defaults.
func Decode(r io.Reader) (Settings, error) {
	s := Defaults()
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Defaults(), err
	}
	if s.Schema > Schema {
		return Defaults(), fmt.Errorf("settings schema %d is newer than this version understands (%d)", s.Schema, Schema)
	}
	s.Schema = Schema
	return s, nil
}

func (s Settings) clone() Settings {
	s.Detection = append([]detect.Rule(nil), s.Detection...)
	s.Noise = append([]noise.Rule(nil), s.Noise...)
	return s
}

// Store keeps the current settings and saves them to a file.
type Store struct {
	path    string // empty: memory only
	mu      sync.RWMutex
	cur     Settings
	rev     int64
	changed chan struct{}
}

// ErrInvalidFile is wrapped by Open when the saved file cannot be used; the
// store then holds the defaults and the file is left untouched until the
// next save.
var ErrInvalidFile = errors.New("settings file is invalid, using defaults")

// Open loads path. A missing file gives the defaults (written on the first
// save). An unreadable file gives the defaults and an error wrapping
// ErrInvalidFile: the service keeps running and logs it.
func Open(path string) (*Store, error) {
	st := &Store{path: path, cur: Defaults(), rev: 1, changed: make(chan struct{}, 1)}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("%w: %v", ErrInvalidFile, err)
	}
	defer f.Close()
	s, err := Decode(f)
	if err == nil {
		_, err = s.Compile()
	}
	if err != nil {
		return st, fmt.Errorf("%w: %s: %v", ErrInvalidFile, path, err)
	}
	st.cur = s
	return st, nil
}

// NewMemory returns a store that is not saved anywhere (tests, demo).
func NewMemory(s Settings) *Store {
	return &Store{cur: s.clone(), rev: 1, changed: make(chan struct{}, 1)}
}

// Get returns a copy of the current settings and their revision.
func (st *Store) Get() (Settings, int64) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.cur.clone(), st.rev
}

// ErrConflict is returned by Put when the settings changed in the meantime.
var ErrConflict = errors.New("settings were changed by someone else; reload and try again")

// Put validates and saves s. rev must be the revision the caller read
// (0 skips the check). It returns the new revision.
func (st *Store) Put(s Settings, rev int64) (int64, error) {
	s.Schema = Schema
	if _, err := s.Compile(); err != nil {
		return 0, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if rev != 0 && rev != st.rev {
		return 0, ErrConflict
	}
	if st.path != "" {
		if err := writeAtomic(st.path, s); err != nil {
			return 0, err
		}
	}
	st.cur = s.clone()
	st.rev++
	select {
	case st.changed <- struct{}{}:
	default:
	}
	return st.rev, nil
}

// Changed is signalled after every successful Put.
func (st *Store) Changed() <-chan struct{} { return st.changed }

// Path returns the settings file ("" for a memory store).
func (st *Store) Path() string { return st.path }

func writeAtomic(path string, s Settings) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
