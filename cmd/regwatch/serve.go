// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/logring"
	"github.com/r4d1um/regwatch/internal/session"
	"github.com/r4d1um/regwatch/internal/settings"
	"github.com/r4d1um/regwatch/internal/watch"
	"github.com/r4d1um/regwatch/internal/web"
)

// serveConfig is shared by "regwatch run" (console) and "regwatch service".
type serveConfig struct {
	Mode     string // "console" or "service"
	Data     string
	Listen   string // "" disables the web UI
	Once     bool
	Override func(*settings.Settings)
	Log      *logring.Ring
	Deps     session.Deps // Log, Version, ReportDir and WorkDir are filled in
	// NewSource returns the event source; ready is called once events flow.
	NewSource func(ready func()) etw.Source
	// Ready is called after the source is ready and the web UI listens
	// (the service reports "running" here).
	Ready func()
	// Listening receives the web UI address (tests listen on port 0).
	Listening func(addr string)
}

// serve runs the watcher and the web UI until ctx ends or the event source
// fails.
func serve(ctx context.Context, c serveConfig) error {
	logf := c.Log.Printf
	logf("regwatch %s (%s) starting, data in %s", version, c.Mode, c.Data)
	store, err := settings.Open(filepath.Join(c.Data, "settings.json"))
	if err != nil {
		if !errors.Is(err, settings.ErrInvalidFile) {
			return err
		}
		logf("WARNING: %v; saving in the web UI replaces the file", err)
	}

	d := c.Deps
	d.Log, d.Version = logf, version
	d.ReportDir, d.WorkDir = filepath.Join(c.Data, "reports"), filepath.Join(c.Data, "work")
	stats := &watch.Stats{}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var srv *http.Server
	if c.Listen != "" {
		ln, err := net.Listen("tcp", c.Listen)
		if err != nil {
			return fmt.Errorf("web UI: %w", err)
		}
		ui := &web.Server{Version: version, Commit: commit(), Mode: c.Mode, Store: store, Stats: stats,
			Log: c.Log, ReportDir: d.ReportDir}
		srv = &http.Server{Handler: ui.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logf("web UI stopped: %v", err)
			}
		}()
		logf("web UI on http://%s/", ln.Addr())
		if c.Listening != nil {
			c.Listening(ln.Addr().String())
		}
		defer func() {
			sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer scancel()
			_ = srv.Shutdown(sctx)
		}()
	}

	events := make(chan etw.Event, 4096)
	srcDone := make(chan error, 1)
	src := c.NewSource(func() {
		logf("watching process starts, reports go to %s", d.ReportDir)
		if c.Ready != nil {
			c.Ready()
		}
	})
	go func() {
		srcDone <- src.Run(ctx, func(e etw.Event) {
			select {
			case events <- e:
			case <-ctx.Done():
			}
		})
	}()

	err = watch.Run(ctx, events, srcDone, watch.Options{Deps: d, Store: store, Override: c.Override,
		Once: c.Once, Stats: stats})
	if err != nil {
		logf("stopped with error: %v", err)
	} else {
		logf("stopped")
	}
	return err
}

// commit is the VCS revision the binary was built from, if known.
func commit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	rev, dirty := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev != "" && dirty {
		rev += "-dirty"
	}
	return rev
}
