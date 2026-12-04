// SPDX-License-Identifier: MIT

// Command demoreport runs a complete monitored session on sample data - fake
// process events, fake "reg save" writing the sample install scenario - and
// writes the resulting report. Use it to look at report changes without Windows:
//
//	go run ./tools/demoreport -out /tmp/demo
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
	"github.com/r4d1um/regwatch/internal/filelog"
	"github.com/r4d1um/regwatch/internal/filelog/filelogtest"
	"github.com/r4d1um/regwatch/internal/folders"
	"github.com/r4d1um/regwatch/internal/folders/folderstest"
	"github.com/r4d1um/regwatch/internal/hive/hivetest"
	"github.com/r4d1um/regwatch/internal/noise"
	"github.com/r4d1um/regwatch/internal/proc"
	"github.com/r4d1um/regwatch/internal/reglog"
	"github.com/r4d1um/regwatch/internal/reglog/reglogtest"
	"github.com/r4d1um/regwatch/internal/session"
	"github.com/r4d1um/regwatch/internal/settings"
)

func main() {
	out := flag.String("out", "demo-report", "report directory")
	regLog := flag.Bool("registry-log", true, "include the sample registry event log (writers per change)")
	withFolders := flag.Bool("folders", true, "include the sample folder listing (new and deleted folders, cleanup.ps1)")
	folderLog := flag.Bool("folder-log", true, "include the sample folder event log (creators per new folder; needs -folders)")
	flag.Parse()
	folders.SampleWindowsEnv()
	t0 := time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	work, err := os.MkdirTemp("", "regwatch-demo-")
	if err != nil {
		fail(err)
	}
	defer os.RemoveAll(work)

	m, _ := detect.NewMatcher(detect.DefaultRules())
	f, _ := noise.New(noise.Defaults())
	var fs *folders.Setup
	if *withFolders {
		c, err := settings.Defaults().Compile()
		if err != nil {
			fail(err)
		}
		fs = c.Folders
	}
	r := session.New(session.Deps{
		Suspend:   func(uint32) (proc.ResumeFunc, error) { return func() error { return nil }, nil },
		Saver:     hivetest.NewScenarioSaver(hivetest.InstallScenario()),
		Users:     func() ([]string, error) { return []string{hivetest.SampleSID}, nil },
		Log:       func(format string, a ...any) { fmt.Printf("  "+format+"\n", a...) },
		Version:   "demo",
		ReportDir: *out,
		WorkDir:   work,
		// Sample registry events for the scenario (see reglogtest).
		RegistryLog: *regLog,
		StartRegistryLog: func() (session.RegistryLog, error) {
			return reglog.Start(reglogtest.Source{Events: reglogtest.InstallScenario(t0)}.New(), time.Second)
		},
		// Sample file system before and after the install (see folderstest).
		FolderSetup: fs,
		Folders:     folderstest.InstallScenario().Lister,
		// Sample folder events for the scenario (see filelogtest).
		FolderLog: *folderLog,
		StartFolderLog: func() (session.FolderLog, error) {
			return filelog.Start(filelogtest.Source{Events: filelogtest.InstallScenario(t0)}.New(), time.Second)
		},
	}, detect.NewTracker(m, detect.Config{Grace: 15 * time.Second, MaxDuration: time.Hour, EndWhen: detect.EndTree}), f)

	ctx := context.Background()
	ev := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	r.ProcessStarted(ctx, detect.Process{PID: 4120, PPID: 3312, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`,
		CommandLine: `"C:\Users\ops\Downloads\WidgetSetup.exe"`}, ev(0))
	r.ProcessStarted(ctx, detect.Process{PID: 4188, PPID: 4120, Image: `C:\Windows\System32\msiexec.exe`,
		CommandLine: `"C:\Windows\System32\msiexec.exe" /i "C:\Users\ops\AppData\Local\Temp\widget.msi" /qb`}, ev(3))
	r.ProcessStarted(ctx, detect.Process{PID: 912, PPID: 700, Image: `C:\Windows\System32\msiexec.exe`,
		CommandLine: `C:\Windows\system32\msiexec.exe /V`}, ev(4))
	r.ProcessStarted(ctx, detect.Process{PID: 5040, PPID: 912, Image: `C:\Windows\System32\msiexec.exe`,
		CommandLine: `C:\Windows\System32\MsiExec.exe -Embedding 6F1A0C`}, ev(20))
	r.ProcessStopped(5040, ev(40))
	r.ProcessStopped(4188, ev(70))
	r.ProcessStopped(4120, ev(72))
	r.ProcessStopped(912, ev(80))
	dir, err := r.Tick(ctx, ev(95))
	if err != nil || dir == "" {
		fail(fmt.Errorf("no report: %v", err))
	}
	fmt.Println("report:", dir)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "demoreport:", err)
	os.Exit(1)
}
