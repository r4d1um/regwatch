// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"context"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/filelog"
	"github.com/r4d1um/regwatch/internal/folders"
	"github.com/r4d1um/regwatch/internal/logring"
	"github.com/r4d1um/regwatch/internal/proc"
	"github.com/r4d1um/regwatch/internal/reglog"
	"github.com/r4d1um/regwatch/internal/session"
	"github.com/r4d1um/regwatch/internal/snapshot"
)

// ETW session names of "regwatch run"; the service uses the default names,
// so both can run at the same time.
const (
	consoleSession         = etw.DefaultSessionName + " (console)"
	consoleRegistrySession = etw.DefaultRegistrySessionName + " (console)"
	consoleFileSession     = etw.DefaultFileSessionName + " (console)"
)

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

func windowsDeps(registrySession, fileSession string) session.Deps {
	return session.Deps{Suspend: proc.Suspend, Saver: snapshot.RegSaver{}, Users: snapshot.LoadedUsers,
		Folders: func(bool) folders.Lister { return folders.OS{} },
		StartRegistryLog: func() (session.RegistryLog, error) {
			l, err := reglog.Start(func(ready func(), stopped func(etw.RegistryStats)) etw.RegistrySource {
				return etw.KernelRegistry{SessionName: registrySession, Ready: ready, Stopped: stopped}
			}, 10*time.Second)
			if err != nil {
				return nil, err // not a typed nil in the interface
			}
			return l, nil
		},
		CanonPath: etw.LongPath,
		StartFolderLog: func() (session.FolderLog, error) {
			l, err := filelog.Start(func(ready func(), stopped func(etw.FileStats)) etw.FileSource {
				return etw.KernelFile{SessionName: fileSession, Ready: ready, Stopped: stopped}
			}, 10*time.Second)
			if err != nil {
				return nil, err
			}
			return l, nil
		}}
}

// runConsole watches process starts in the foreground (Ctrl+C to stop).
func runConsole(args []string) error {
	c, err := parseRunFlags(args)
	if err != nil {
		return err
	}
	c.Log = logring.New(500, os.Stdout)
	c.Deps = windowsDeps(consoleRegistrySession, consoleFileSession)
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
	c.Deps = windowsDeps(etw.DefaultRegistrySessionName, etw.DefaultFileSessionName)
	c.NewSource = func(ready func()) etw.Source { return etw.KernelProcess{Ready: ready} }
	return runAsService("RegWatch", func(ctx context.Context, ready func()) error {
		c.Ready = ready
		return serve(ctx, c)
	})
}
