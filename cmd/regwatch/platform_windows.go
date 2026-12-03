// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/noise"
	"github.com/r4d1um/regwatch/internal/proc"
	"github.com/r4d1um/regwatch/internal/session"
	"github.com/r4d1um/regwatch/internal/snapshot"
)

// platformCommand handles the Windows-only commands.
func platformCommand(args []string) (bool, error) {
	if args[0] != "run" {
		return false, nil
	}
	return true, runConsole(args[1:])
}

// runConsole watches process starts in the foreground (Ctrl+C to stop).
// The service wrapper and the settings UI build on this loop.
func runConsole(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	data := fs.String("data", filepath.Join(os.Getenv("ProgramData"), "RegWatch"), `directory for reports (DATA\reports) and snapshots (DATA\work)`)
	cfg := detect.DefaultConfig()
	fs.DurationVar(&cfg.Grace, "grace", cfg.Grace, "wait this long after the last process exited before the second snapshot")
	fs.DurationVar(&cfg.MaxDuration, "max-duration", cfg.MaxDuration, "end a session that runs longer than this")
	once := fs.Bool("once", false, "exit after the first report")
	keep := fs.Bool("keep-hives", false, "keep the raw snapshot files")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() != 0 {
		return usageError{"run takes no arguments"}
	}

	m, err := detect.NewMatcher(detect.DefaultRules())
	if err != nil {
		return err
	}
	f, err := noise.New(noise.Defaults())
	if err != nil {
		return err
	}
	logf := func(format string, a ...any) { fmt.Printf(time.Now().Format("15:04:05 ")+format+"\n", a...) }
	r := session.New(session.Deps{
		Suspend:   proc.Suspend,
		Saver:     snapshot.RegSaver{},
		Users:     snapshot.LoadedUsers,
		Log:       logf,
		Version:   version,
		ReportDir: filepath.Join(*data, "reports"),
		WorkDir:   filepath.Join(*data, "work"),
		KeepHives: *keep,
	}, detect.NewTracker(m, cfg), f)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	events := make(chan etw.Event, 4096)
	errc := make(chan error, 1)
	src := etw.KernelProcess{Ready: func() {
		logf("watching process starts, reports go to %s (Ctrl+C to stop)", filepath.Join(*data, "reports"))
	}}
	go func() { errc <- src.Run(ctx, func(e etw.Event) { events <- e }) }()

	// Images of the processes seen since the start, for parent rules.
	images := map[uint32]string{}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case e := <-events:
			switch e.Kind {
			case etw.ProcessStart:
				images[e.PID] = e.Image
				r.ProcessStarted(ctx, detect.Process{PID: e.PID, PPID: e.PPID, Image: e.Image,
					CommandLine: e.CommandLine, ParentImage: images[e.PPID]}, e.Time)
			case etw.ProcessStop:
				r.ProcessStopped(e.PID, e.Time)
				delete(images, e.PID)
			}
		case now := <-tick.C:
			dir, err := r.Tick(ctx, now)
			if err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
			}
			if dir != "" && *once {
				return nil
			}
		case err := <-errc:
			if err == nil && ctx.Err() != nil {
				_, err = r.Stop(context.Background(), time.Now(), "stopped by user")
			}
			return err
		}
	}
}
