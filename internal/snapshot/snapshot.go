// SPDX-License-Identifier: MIT

// Package snapshot saves the hives that installers write to (HKLM\SOFTWARE,
// HKLM\SYSTEM and the hives of logged-on users) into files, so they can be
// compared offline. On Windows the files come from "reg save"; tests use a
// fake Saver.
package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Target is one hive to save.
type Target struct {
	Mount    string // path in the report, e.g. HKLM\SOFTWARE
	Key      string // key to save; the same as Mount for live keys
	File     string // file name inside the snapshot directory
	Required bool   // failure to save it fails the snapshot
}

// Targets returns the machine hives plus NTUSER and UsrClass of each loaded
// user profile (SIDs as found under HKEY_USERS).
func Targets(userSIDs []string) []Target {
	t := []Target{
		{Mount: `HKLM\SOFTWARE`, Key: `HKLM\SOFTWARE`, File: "SOFTWARE.hiv", Required: true},
		{Mount: `HKLM\SYSTEM`, Key: `HKLM\SYSTEM`, File: "SYSTEM.hiv", Required: true},
	}
	sids := append([]string(nil), userSIDs...)
	sort.Strings(sids)
	for _, sid := range sids {
		if strings.HasSuffix(strings.ToUpper(sid), "_CLASSES") {
			continue
		}
		t = append(t,
			Target{Mount: `HKU\` + sid, Key: `HKU\` + sid, File: sid + ".hiv"},
			Target{Mount: `HKU\` + sid + "_Classes", Key: `HKU\` + sid + "_Classes", File: sid + "_Classes.hiv"},
		)
	}
	return t
}

// Saver writes one key to a hive file. The file does not exist when Save is called.
type Saver interface {
	Save(ctx context.Context, key, file string) error
}

// Snapshot is a set of saved hives.
type Snapshot struct {
	Dir      string
	Files    map[string]string // mount -> file path
	Warnings []string
}

// Parallel is how many hives are saved at once. Saving in parallel keeps the
// time the installer stays suspended short.
const Parallel = 3

// Take saves all targets into dir. Each hive is written under a temporary
// name and renamed when complete. Optional targets that fail (a user logged
// off in between) become warnings.
func Take(ctx context.Context, s Saver, dir string, targets []Target) (*Snapshot, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	snap := &Snapshot{Dir: dir, Files: map[string]string{}}
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs []error
		sem  = make(chan struct{}, Parallel)
	)
	for _, t := range targets {
		wg.Add(1)
		go func(t Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			final := filepath.Join(dir, t.File)
			tmp := final + ".tmp"
			_ = os.Remove(tmp)
			err := s.Save(ctx, t.Key, tmp)
			if err == nil {
				err = os.Rename(tmp, final)
			}
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				snap.Files[t.Mount] = final
			case t.Required:
				errs = append(errs, fmt.Errorf("save %s: %w", t.Key, err))
			default:
				snap.Warnings = append(snap.Warnings, fmt.Sprintf("skipped %s: %v", t.Key, err))
			}
			if err != nil {
				_ = os.Remove(tmp)
			}
		}(t)
	}
	wg.Wait()
	sort.Strings(snap.Warnings)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return snap, nil
}

// Remove deletes the snapshot files (hives are large and may hold secrets).
func (s *Snapshot) Remove() error {
	var errs []error
	for _, f := range s.Files {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
