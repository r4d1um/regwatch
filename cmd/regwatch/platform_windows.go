// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"context"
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
	return true, runConsole()
}

// runConsole watches process starts in the foreground (Ctrl+C to stop).
// The service wrapper and the settings UI build on this loop.
func runConsole() error {
	data := filepath.Join(os.Getenv("ProgramData"), "RegWatch")
	m, err := detect.NewMatcher(detect.DefaultRules())
	if err != nil {
		return err
	}
	f, err := noise.New(noise.Defaults())
	if err != nil {
		return err
	}
	r := session.New(session.Deps{
		Suspend:   proc.Suspend,
		Saver:     snapshot.RegSaver{},
		Users:     snapshot.LoadedUsers,
		Log:       func(format string, a ...any) { fmt.Printf(time.Now().Format("15:04:05 ")+format+"\n", a...) },
		Version:   version,
		ReportDir: filepath.Join(data, "reports"),
		WorkDir:   filepath.Join(data, "work"),
	}, detect.NewTracker(m, detect.DefaultConfig()), f)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	events := make(chan etw.Event, 1024)
	errc := make(chan error, 1)
	go func() { errc <- (etw.KernelProcess{}).Run(ctx, func(e etw.Event) { events <- e }) }()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case e := <-events:
			switch e.Kind {
			case etw.ProcessStart:
				r.ProcessStarted(ctx, detect.Process{PID: e.PID, PPID: e.PPID, Image: e.Image, CommandLine: e.CommandLine}, e.Time)
			case etw.ProcessStop:
				r.ProcessStopped(e.PID, e.Time)
			}
		case now := <-tick.C:
			if _, err := r.Tick(ctx, now); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
			}
		case err := <-errc:
			return err
		case <-ctx.Done():
			_, err := r.Stop(context.Background(), time.Now(), "stopped by user")
			return err
		}
	}
}
