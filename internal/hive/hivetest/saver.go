// SPDX-License-Identifier: MIT

package hivetest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// ScenarioSaver is a fake snapshot.Saver: it writes the InstallScenario hives
// instead of calling "reg save" - the "before" trees when the target folder
// is named "before", the "after" trees otherwise. Keys outside the scenario
// (e.g. the user's _Classes hive) fail like an unloaded hive.
type ScenarioSaver struct{ pairs map[string]HivePair }

// NewScenarioSaver returns a ScenarioSaver; with no pairs every save fails.
func NewScenarioSaver(pairs []HivePair) *ScenarioSaver {
	s := &ScenarioSaver{pairs: map[string]HivePair{}}
	for _, p := range pairs {
		s.pairs[p.Mount] = p
	}
	return s
}

// Save implements snapshot.Saver.
func (s *ScenarioSaver) Save(_ context.Context, key, file string) error {
	p, ok := s.pairs[key]
	if !ok {
		return errors.New("the system cannot find the file specified")
	}
	tree := p.After
	if filepath.Base(filepath.Dir(file)) == "before" {
		tree = p.Before
	}
	return os.WriteFile(file, Write(tree, Options{}), 0o600)
}
