// SPDX-License-Identifier: MIT

package folders_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/folders"
)

// TestLiveSystemDrive lists the default roots twice and logs how long it
// takes (the first time with a cold cache when it runs first in the job),
// how many folders there are, what could not be read and what changed in
// between (background noise of an idle machine). Then it warms up the whole
// system drive with background I/O priority and lists it once more, to show
// what the warm-up buys. It only fails on errors, not on time. It runs in CI
// or with REGWATCH_LIVE_SCAN=1.
func TestLiveSystemDrive(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" && os.Getenv("REGWATCH_LIVE_SCAN") != "1" {
		t.Skip("set REGWATCH_LIVE_SCAN=1 to list the whole system drive")
	}
	cfg := folders.Config{}
	for _, r := range folders.DefaultRoots {
		cfg.Roots = append(cfg.Roots, folders.CleanRoot(folders.Expand(r, os.Getenv)))
	}
	for _, e := range folders.DefaultExclude {
		cfg.Exclude = append(cfg.Exclude, folders.Expand(e, os.Getenv))
	}
	t.Logf("roots %q, exclude %q", cfg.Roots, cfg.Exclude)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	b, err := folders.Before(ctx, folders.OS{}, cfg, filepath.Join(t.TempDir(), "before.gz"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first listing: %d folders in %s, %d unreadable", b.Stats.Dirs, b.Stats.Took.Round(time.Millisecond), b.Stats.Denied)
	for _, d := range b.Stats.DeniedSample {
		t.Logf("  unreadable: %s", d)
	}

	time.Sleep(5 * time.Second)
	res, err := b.Compare(ctx, folders.OS{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("second listing: %d folders in %s, %d unreadable, incomplete %v",
		res.After.Dirs, res.After.Took.Round(time.Millisecond), res.After.Denied, res.Incomplete)
	f, err := folders.NewFilter(folders.Defaults(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []struct {
		name string
		list []folders.Folder
	}{{"added", res.Added}, {"deleted", res.Deleted}} {
		for _, x := range kind.list {
			rule, _ := f.Match(x.Path)
			t.Logf("  idle %s: %s (files %d, dirs %d, bytes %d) noise rule %q", kind.name, x.Path, x.Files, x.Dirs, x.Bytes, rule)
		}
	}
	if res.Incomplete {
		t.Error("the second listing did not finish in time")
	}

	drive := folders.Config{Roots: []string{folders.CleanRoot(os.Getenv("SystemDrive"))}, Exclude: cfg.Exclude}
	st, err := folders.Warm(ctx, folders.OS{}, drive)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("warm-up of %s (background I/O): %d folders in %s, %d unreadable", drive.Roots[0], st.Dirs, st.Took.Round(time.Millisecond), st.Denied)
	whole, err := folders.Before(ctx, folders.OS{}, drive, filepath.Join(t.TempDir(), "whole.gz"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("whole drive after the warm-up: %d folders in %s", whole.Stats.Dirs, whole.Stats.Took.Round(time.Millisecond))
}
