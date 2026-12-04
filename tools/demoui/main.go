// SPDX-License-Identifier: MIT

// Command demoui serves the web UI on sample data without Windows: a few
// reports made from the sample install scenario, a status with a running
// session and some log lines. Use it to look at UI changes:
//
//	go run ./tools/demoui -listen 127.0.0.1:8765 -data /tmp/regwatch-demo
package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/r4d1um/regwatch/internal/folders"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
	"github.com/r4d1um/regwatch/internal/logring"
	"github.com/r4d1um/regwatch/internal/session"
	"github.com/r4d1um/regwatch/internal/settings"
	"github.com/r4d1um/regwatch/internal/watch"
	"github.com/r4d1um/regwatch/internal/watch/watchtest"
	"github.com/r4d1um/regwatch/internal/web"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8765", "address of the web UI")
	data := flag.String("data", filepath.Join(os.TempDir(), "regwatch-demo"), "directory for the sample reports")
	unhealthy := flag.Bool("unhealthy", false, "show the event source as stopped")
	flag.Parse()
	folders.SampleWindowsEnv()

	now := time.Now().UTC().Truncate(time.Second)
	reportDir := filepath.Join(*data, "reports")
	_ = os.RemoveAll(reportDir)
	logs := logring.New(500, nil)
	installs := []struct {
		ago   time.Duration
		image string
		rule  string
	}{
		{26 * time.Hour, `C:\Users\ops\Downloads\WidgetSetup-1.1.exe`, "setup-exe"},
		{5 * time.Hour, `C:\Users\ops\Downloads\ContosoAgentInstall.exe`, "install-exe"},
		{40 * time.Minute, `C:\Users\ops\Downloads\WidgetSetup.exe`, "setup-exe"},
	}
	for _, in := range installs {
		if err := install(reportDir, now.Add(-in.ago), in.image, logs); err != nil {
			log.Fatal(err)
		}
	}

	st := &watch.Stats{}
	status := watch.Status{Started: now.Add(-27 * time.Hour), LastTick: now, SourceRunning: !*unhealthy,
		Events: 18342, ProcessStarts: 9170, Sessions: 3, Reports: 3, Errors: 1, SettingsApplied: 2,
		LastError:   `HKU\S-1-5-21-1111111111-2222222222-3333333333-1001_Classes: hive not loaded (user logged off)`,
		LastErrorAt: now.Add(-5 * time.Hour), LastReport: filepath.Join(reportDir, "latest"), LastReportAt: now.Add(-39 * time.Minute),
		ActiveSession: now.Add(-50*time.Second).Format("20060102-150405") + "-4", ActiveRule: "msi-install",
		ActiveSince: now.Add(-50 * time.Second), ActiveProcesses: 3,
		WarmUps: 9, LastWarmUpAt: now.Add(-74 * time.Minute), LastWarmUpSeconds: 41.3, LastWarmUpDirs: 61874}
	st.Set(status)
	go func() { // keep the loop "alive" for /healthz
		for range time.Tick(time.Second) {
			s := st.Get()
			s.LastTick = time.Now()
			st.Set(s)
		}
	}()
	logs.Printf(`session %s: begins with pid 6120 (C:\Windows\System32\msiexec.exe), rule msi-install`, status.ActiveSession)
	logs.Printf("session %s: pid 912 (C:\\Windows\\System32\\msiexec.exe) joined: rule msi-server", status.ActiveSession)

	ui := &web.Server{Version: "0.2.0-demo", Commit: "4355ac813ddf71f4adadb1ffc1d1644fa4f33ebe", Mode: "service",
		Store: settings.NewMemory(settings.Defaults()), Stats: st, Log: logs, ReportDir: reportDir}
	fmt.Printf("demo UI on http://%s/ (reports in %s)\n", *listen, reportDir)
	srv := &http.Server{Addr: *listen, Handler: ui.Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// install runs one sample session ending at the given time.
func install(reportDir string, end time.Time, image string, logs *logring.Ring) error {
	work, err := os.MkdirTemp("", "regwatch-demoui-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	d := watchtest.Deps(reportDir, work, logs.Printf)
	d.Version = "0.2.0-demo"
	s := settings.Defaults()
	c, _ := s.Compile()
	d.FolderSetup = c.Folders
	r := session.New(d, detect.NewTracker(c.Matcher, c.Config), c.Filter)
	ctx := context.Background()
	start := end.Add(-90 * time.Second)
	r.ProcessStarted(ctx, detect.Process{PID: 4120, PPID: 3312, Image: image, CommandLine: `"` + image + `"`}, start)
	r.ProcessStarted(ctx, detect.Process{PID: 4188, PPID: 4120, Image: `C:\Windows\System32\msiexec.exe`,
		CommandLine: `"C:\Windows\System32\msiexec.exe" /i "C:\Users\ops\AppData\Local\Temp\widget.msi" /qb`}, start.Add(3*time.Second))
	r.ProcessStopped(4188, start.Add(60*time.Second))
	r.ProcessStopped(4120, start.Add(70*time.Second))
	dir, err := r.Tick(ctx, end)
	if err == nil && dir == "" {
		err = fmt.Errorf("no report for %s", image)
	}
	return err
}
