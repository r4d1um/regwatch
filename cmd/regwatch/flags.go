// SPDX-License-Identifier: MIT

package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"

	"github.com/r4d1um/regwatch/internal/settings"
)

// Default web UI addresses: the console gets its own port, so "regwatch run"
// works next to an installed service.
const (
	serviceListen = "127.0.0.1:8765"
	consoleListen = "127.0.0.1:8766"
)

func defaultDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = os.TempDir()
	}
	return filepath.Join(pd, "RegWatch")
}

// parseRunFlags parses the flags of "regwatch run". Flags that change
// settings only override them for this run; they are never saved.
func parseRunFlags(args []string) (serveConfig, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	c := serveConfig{Mode: "console"}
	fs.StringVar(&c.Data, "data", defaultDataDir(), `directory for settings.json, reports (DATA\reports) and snapshots (DATA\work)`)
	fs.StringVar(&c.Listen, "listen", consoleListen, `address of the local web UI ("" turns it off)`)
	fs.BoolVar(&c.Once, "once", false, "exit after the first report")
	grace := fs.Duration("grace", 0, "override the grace period after the last process exited")
	maxDur := fs.Duration("max-duration", 0, "override the maximum session length")
	keep := fs.Bool("keep-hives", false, "keep the raw snapshot files")
	regLog := fs.Bool("registry-log", false, "log registry events to say which process wrote each change")
	folderLog := fs.Bool("folder-log", false, "log file events to say which process created each new folder (needs -folders)")
	foldersOn := fs.Bool("folders", true, "list folders before and after each session to find new and deleted folders")
	folderRoots := fs.String("folders-root", "", `override the folders to list, separated by ";" (e.g. "C:\Program Files;D:\Apps"); turns -folders on`)
	folderLimit := fs.Duration("folders-limit", 0, "override the longest time one folder listing may take")
	if err := fs.Parse(args); err != nil {
		return c, usageError{err.Error()}
	}
	if fs.NArg() != 0 {
		return c, usageError{"run takes no arguments"}
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["grace"] || set["max-duration"] || set["keep-hives"] || set["registry-log"] ||
		set["folders"] || set["folders-root"] || set["folders-limit"] || set["folder-log"] {
		c.Override = func(s *settings.Settings) {
			if set["grace"] {
				s.Grace = settings.Duration(*grace)
			}
			if set["max-duration"] {
				s.MaxDuration = settings.Duration(*maxDur)
			}
			if set["keep-hives"] {
				s.KeepHives = *keep
			}
			if set["registry-log"] {
				s.RegistryLog = *regLog
			}
			if set["folders"] {
				s.Folders.Enabled = *foldersOn
			}
			if set["folders-root"] {
				s.Folders.Enabled, s.Folders.Roots = true, nil
				for _, r := range strings.Split(*folderRoots, ";") {
					if r = strings.TrimSpace(r); r != "" {
						s.Folders.Roots = append(s.Folders.Roots, r)
					}
				}
			}
			if set["folders-limit"] {
				s.Folders.Limit = settings.Duration(*folderLimit)
			}
			if set["folder-log"] {
				s.Folders.Log = *folderLog
			}
		}
	}
	return c, nil
}

// parseServiceFlags parses the flags of "regwatch service" (the service's
// command line in the Service Control Manager).
func parseServiceFlags(args []string) (serveConfig, error) {
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	c := serveConfig{Mode: "service"}
	fs.StringVar(&c.Data, "data", defaultDataDir(), "directory for settings.json, reports, snapshots and regwatch.log")
	fs.StringVar(&c.Listen, "listen", serviceListen, `address of the local web UI ("" turns it off)`)
	if err := fs.Parse(args); err != nil {
		return c, usageError{err.Error()}
	}
	if fs.NArg() != 0 {
		return c, usageError{"service takes no arguments"}
	}
	return c, nil
}
