// SPDX-License-Identifier: MIT

// Command regwatch records which registry changes an installer makes.
//
// The offline parts (diff, dump) run on any platform. Watching process starts
// and taking the snapshots needs Windows: "regwatch run" in a console,
// "regwatch service" under the Service Control Manager.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/r4d1um/regwatch/internal/hive"
	"github.com/r4d1um/regwatch/internal/hivediff"
	"github.com/r4d1um/regwatch/internal/noise"
	"github.com/r4d1um/regwatch/internal/report"
	"github.com/r4d1um/regwatch/internal/session"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `regwatch - document the registry changes made by installers

Usage:
  regwatch diff [flags] MOUNT=BEFORE,AFTER [MOUNT=BEFORE,AFTER ...]
      Compare hive snapshots (files written by "reg save") and write
      report.json, report.html and undo.reg.
      Example: regwatch diff -out out "HKLM\SOFTWARE=sw-before.hiv,sw-after.hiv"
  regwatch dump [-mount MOUNT] HIVE
      Print every key and value of a hive file.
  regwatch noise-defaults
      Print the built-in noise rules as JSON (a starting point for -noise).
  regwatch run [-data DIR] [-listen ADDR] [-grace 15s] [-max-duration 1h] [-once] [-keep-hives] [-registry-log] [-folder-log]
               [-folders=false] [-folders-root "C:\Program Files;D:\Apps"] [-folders-limit 2m]
      Windows, as administrator: watch process starts (ETW) in this console
      and write a report for every detected install to DIR\reports (default
      %ProgramData%\RegWatch). Web UI on http://127.0.0.1:8766/. Ctrl+C stops.
      -grace, -max-duration, -keep-hives, -registry-log, -folder-log and the -folders flags
      override the saved settings for this run only. -registry-log lists which
      process wrote each change. Folders created by the install are listed
      too (with cleanup.ps1 to remove them); -folders-root limits the listing
      to some folders instead of the whole system drive. -folder-log lists
      which process created each new folder.
  regwatch service [-data DIR] [-listen ADDR]
      The Windows service (started by the Service Control Manager; install it
      with scripts/Install-RegWatch.ps1). Web UI on http://127.0.0.1:8765/,
      log in DIR\regwatch.log.
  regwatch version

Run "regwatch diff -h" for the diff flags.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "diff":
		err = cmdDiff(args[1:], stdout)
	case "dump":
		err = cmdDump(args[1:], stdout)
	case "noise-defaults":
		err = writeRulesJSON(stdout, noise.Defaults())
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "regwatch", version)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		if handled, e := platformCommand(args); handled {
			err = e
			break
		}
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

type pair struct{ mount, before, after string }

func parsePair(s string) (pair, error) {
	mount, files, ok := strings.Cut(s, "=")
	b, a, ok2 := strings.Cut(files, ",")
	if !ok || !ok2 || mount == "" || b == "" || a == "" {
		return pair{}, usageError{fmt.Sprintf("bad hive pair %q, want MOUNT=BEFORE,AFTER", s)}
	}
	return pair{mount: strings.Trim(mount, `\`), before: b, after: a}, nil
}

func cmdDiff(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	out := fs.String("out", ".", "directory for report.json, report.html and undo.reg")
	rulesFile := fs.String("noise", "", "JSON file with noise rules (default: built-in rules)")
	noNoise := fs.Bool("no-noise", false, "do not filter anything")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() == 0 {
		return usageError{"diff needs at least one MOUNT=BEFORE,AFTER pair"}
	}
	rules := noise.Defaults()
	switch {
	case *noNoise:
		rules = nil
	case *rulesFile != "":
		var err error
		if rules, err = noise.Load(*rulesFile); err != nil {
			return err
		}
	}
	filter, err := noise.New(rules)
	if err != nil {
		return err
	}

	started := time.Now().UTC()
	var kept, filtered []hivediff.Change
	var hives []report.Hive
	var warnings []string
	for _, arg := range fs.Args() {
		p, err := parsePair(arg)
		if err != nil {
			return err
		}
		b, err := hive.Open(p.before)
		if err != nil {
			return err
		}
		a, err := hive.Open(p.after)
		if err != nil {
			return err
		}
		for _, h := range []struct {
			name string
			h    *hive.Hive
		}{{p.before, b}, {p.after, a}} {
			if h.h.Dirty {
				warnings = append(warnings, h.name+": hive is dirty (copied during a write); results may be incomplete")
			}
		}
		cs, err := hivediff.Diff(b, a, p.mount)
		if err != nil {
			return fmt.Errorf("%s: %w", p.mount, err)
		}
		k, n := filter.Split(cs)
		kept, filtered = append(kept, k...), append(filtered, n...)
		hives = append(hives, report.Hive{Mount: p.mount, Before: p.before, After: p.after})
	}

	r := report.New(version, report.Session{ID: "manual-" + started.Format("20060102-150405"),
		Started: started, Ended: time.Now().UTC()}, hives, kept, filtered)
	r.Warnings = warnings
	if err := session.WriteReport(r, *out); err != nil {
		return err
	}
	printSummary(stdout, r, *out)
	return nil
}

func printSummary(w io.Writer, r *report.Report, dir string) {
	color := isTerminal(w)
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	s := r.Summary
	fmt.Fprintln(w, paint("1", "regwatch diff")+"  "+paint("2", r.Session.ID))
	rows := []struct {
		label string
		n     int
		code  string
	}{
		{"keys added", s.KeysAdded, "32"}, {"keys deleted", s.KeysDeleted, "31"},
		{"values added", s.ValuesAdded, "32"}, {"values changed", s.ValuesChanged, "33"},
		{"values deleted", s.ValuesDeleted, "31"}, {"filtered as noise", r.Filtered, "90"},
	}
	for _, row := range rows {
		fmt.Fprintf(w, "  %s %s\n", paint(row.code, fmt.Sprintf("%6d", row.n)), row.label)
	}
	for _, e := range r.Environment {
		fmt.Fprintf(w, "  %s %s\n", paint("36", "   env"), envLine(e))
	}
	for _, warn := range r.Warnings {
		fmt.Fprintln(w, paint("33", "  ! "+warn))
	}
	fmt.Fprintf(w, "  -> %s\n", filepath.Join(dir, "report.html"))
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func cmdDump(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("dump", flag.ContinueOnError)
	mount := fs.String("mount", "", "prefix for the printed key paths")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() != 1 {
		return usageError{"dump needs exactly one hive file"}
	}
	h, err := hive.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	return h.Walk(func(path string, k *hive.Key) error {
		full := strings.Trim(*mount+`\`+path, `\`)
		fmt.Fprintf(stdout, "[%s]  %s\n", full, k.LastWrite.UTC().Format(time.RFC3339))
		vals, err := k.Values()
		if err != nil {
			return err
		}
		for _, v := range vals {
			name := v.Name
			if name == "" {
				name = "(Default)"
			}
			fmt.Fprintf(stdout, "  %s  %s  %s\n", name, hive.TypeName(v.Type), hive.Display(v.Type, v.Data, 64))
		}
		return nil
	})
}

// envLine is one environment variable change for the console summary.
func envLine(e report.EnvChange) string {
	verb := map[hivediff.Kind]string{hivediff.ValueAdded: "added", hivediff.ValueDeleted: "deleted"}[e.Kind]
	if verb == "" {
		verb = "changed"
	}
	s := fmt.Sprintf("%s %s %s", e.Scope, e.Name, verb)
	for _, a := range e.EntriesAdded {
		s += " +" + a
	}
	for _, d := range e.EntriesRemoved {
		s += " -" + d
	}
	if e.Reordered {
		s += " (reordered)"
	}
	return s
}
