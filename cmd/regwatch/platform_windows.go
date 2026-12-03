// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"context"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/logring"
	"github.com/r4d1um/regwatch/internal/proc"
	"github.com/r4d1um/regwatch/internal/session"
	"github.com/r4d1um/regwatch/internal/snapshot"
)

// consoleSession is the ETW session name of "regwatch run"; the service
// uses etw.DefaultSessionName, so both can run at the same time.
const consoleSession = etw.DefaultSessionName + " (console)"

// platformCommand handles the Windows-only commands.
func platformCommand(args []string) (bool, error) {
	switch args[0] {
	case "run":
		return true, runConsole(args[1:])
	case "service":
		return true, runService(args[1:])
	}
	return false, nil
}

func windowsDeps() session.Deps {
	return session.Deps{Suspend: proc.Suspend, Saver: snapshot.RegSaver{}, Users: snapshot.LoadedUsers}
}

// runConsole watches process starts in the foreground (Ctrl+C to stop).
func runConsole(args []string) error {
	c, err := parseRunFlags(args)
	if err != nil {
		return err
	}
	c.Log = logring.New(500, os.Stdout)
	c.Deps = windowsDeps()
	c.NewSource = func(ready func()) etw.Source {
		return etw.KernelProcess{SessionName: consoleSession, Ready: ready}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return serve(ctx, c)
}

// runService runs under the Service Control Manager; see service_windows.go.
func runService(args []string) error {
	c, err := parseServiceFlags(args)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.Data, 0o755); err != nil {
		return err
	}
	logFile, err := openLog(filepath.Join(c.Data, "regwatch.log"))
	if err != nil {
		return err
	}
	defer logFile.Close()
	c.Log = logring.New(500, logFile)
	c.Deps = windowsDeps()
	c.NewSource = func(ready func()) etw.Source { return etw.KernelProcess{Ready: ready} }
	return runAsService("RegWatch", func(ctx context.Context, ready func()) error {
		c.Ready = ready
		return serve(ctx, c)
	})
}
