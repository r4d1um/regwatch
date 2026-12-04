// SPDX-License-Identifier: MIT

package filelog

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/filelog/filelogtest"
	"github.com/r4d1um/regwatch/internal/report"
)

var t0 = time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)

func sec(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

func dc(s float64, pid uint32, path string) etw.DirCreated {
	return etw.DirCreated{Time: sec(s), PID: pid, Path: path}
}

func TestCollector(t *testing.T) {
	c := NewSized(8)
	c.Watch(10, sec(0))
	c.Add(dc(1, 10, `C:\a`))
	c.Add(dc(1, 99, `C:\other`))       // never watched
	c.Add(dc(2, 20, `C:\child`))       // child before its start event
	c.Add(dc(9, 20, `C:\after-reuse`)) // PID 20 reused after the child exited
	c.Watch(20, sec(1.5))
	c.Unwatch(20, sec(3))
	c.Add(dc(10, 20, `C:\late`)) // after the window
	c.MaxCreates = 2
	c.Add(dc(4, 10, `C:\b`)) // beyond the limit
	c.SetStats(etw.FileStats{Events: 500, DirCreates: 30, Created: 9, EventsLost: 2, BuffersLost: 1})

	res := c.Result()
	if len(res.Creates) != 2 || res.Creates[0].Path != `C:\a` || res.Creates[1].Path != `C:\child` {
		t.Fatalf("creates = %+v", res.Creates)
	}
	want := Stats{Events: 500, DirCreates: 30, Created: 9, Watched: 2, Dropped: 1, EventsLost: 2, BuffersLost: 1}
	if res.Stats != want {
		t.Errorf("stats = %+v, want %+v", res.Stats, want)
	}
}

func folderReport() (*report.Folders, report.Session) {
	f := &report.Folders{
		Changes: []report.FolderChange{
			{Kind: report.FolderAdded, Path: `C:\Program Files\Contoso\Widget`},
			{Kind: report.FolderAdded, Path: `C:\Users\ops\AppData\Roaming\Contoso`},
			{Kind: report.FolderAdded, Path: `C:\ProgramData\Contoso`},
			{Kind: report.FolderAdded, Path: `C:\Nobody`},
			{Kind: report.FolderDeleted, Path: `C:\Program Files\Contoso\old`},
		},
		Noise: []report.FolderChange{{Kind: report.FolderAdded, Path: `C:\Config.Msi`, Noise: "msi-rollback"}},
	}
	s := report.Session{Processes: []report.Process{
		{PID: 4120, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`, Started: sec(0), Exited: sec(72)},
		{PID: 912, Image: `C:\Windows\System32\msiexec.exe`, Started: sec(4), Exited: sec(80)},
	}}
	return f, s
}

func TestAttribute(t *testing.T) {
	f, s := folderReport()
	res := Result{Creates: []etw.DirCreated{
		dc(5, 912, `c:\program files\contoso\WIDGET`), // case differs
		dc(5, 912, `C:\Program Files\Contoso\Widget\plugins`),
		dc(5, 912, `C:\Program Files\Contoso\Widget\plugins\pdf`),
		dc(5, 4120, `C:\Program Files\Contoso\Widget\locales`), // inside, other process
		dc(5, 912, `C:\Config.Msi\`),                           // trailing backslash, noise
		dc(9, 4120, `C:\Users\ops\AppData\Roaming\Contoso\Widget`),
		dc(9, 4120, `C:\ProgramData\Contoso`),
		dc(9, 912, `C:\ProgramData\Contoso`), // created twice? both count
		dc(9, 4120, `C:\Program Files\Contoso\old`),
		dc(9, 4120, `C:\Temp\gone`),
	}, Stats: Stats{Events: 100, Watched: 10, Dropped: 1, EventsLost: 3}}
	Attribute(f, s, res, nil)

	creators := func(c report.FolderChange) []report.Writer { return c.Creators }
	w := creators(f.Changes[0])
	if len(w) != 1 || w[0].PID != 912 || w[0].Count != 1 || w[0].Partial || w[0].Image != `C:\Windows\System32\msiexec.exe` {
		t.Errorf("Widget creators = %+v (inside folders must not be added when the folder itself has a creator)", w)
	}
	w = creators(f.Changes[1])
	if len(w) != 1 || w[0].PID != 4120 || !w[0].Partial {
		t.Errorf("Roaming\\Contoso creators = %+v, want 4120 partial", w)
	}
	w = creators(f.Changes[2])
	if len(w) != 2 || w[0].PID != 912 || w[1].PID != 4120 {
		t.Errorf("ProgramData\\Contoso creators = %+v, want 912 and 4120", w)
	}
	if f.Changes[3].Creators != nil || f.Changes[4].Creators != nil {
		t.Errorf("creators on %+v / %+v", f.Changes[3], f.Changes[4])
	}
	if w := f.Noise[0].Creators; len(w) != 1 || w[0].PID != 912 {
		t.Errorf("noise creators = %+v", w)
	}
	l := f.Log
	if l == nil || l.Events != 100 || l.Watched != 10 || l.Attributed != 4 || l.Inside != 4 || l.Dropped != 1 ||
		l.EventsLost != 3 || len(l.Unmatched) != 2 {
		t.Fatalf("log = %+v", l)
	}
	if u := l.Unmatched[1]; u.PID != 4120 || u.Path != `C:\Temp\gone` || !u.Time.Equal(sec(9)) {
		t.Errorf("unmatched = %+v", l.Unmatched)
	}

	// Attributing again starts from scratch.
	Attribute(f, s, Result{}, nil)
	if f.Changes[0].Creators != nil || f.Log.Attributed != 0 {
		t.Errorf("second Attribute kept old creators: %+v %+v", f.Changes[0], f.Log)
	}
}

func TestStartAndFinish(t *testing.T) {
	src := filelogtest.Source{Events: filelogtest.InstallScenario(t0), Lost: 4}
	l, err := Start(src.New(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	l.Watch(4120, sec(0))
	l.Watch(912, sec(4))
	res, err := l.Finish()
	if err != nil {
		t.Fatal(err)
	}
	// 4120: two in Temp, package cache (2), Roaming\Contoso\Widget; 912: 10.
	if len(res.Creates) != 15 || res.Stats.EventsLost != 4 || res.Stats.Events == 0 {
		t.Errorf("creates %d, stats %+v", len(res.Creates), res.Stats)
	}

	bad := filelogtest.Source{Err: errors.New("no ETW here")}
	if _, err := Start(bad.New(), time.Second); err == nil {
		t.Error("Start of a failing source: no error")
	}
}

func TestAttributeCanon(t *testing.T) {
	f := &report.Folders{Changes: []report.FolderChange{{Kind: report.FolderAdded, Path: `C:\Users\RUNNER~1\Temp\x\Widget`}}}
	long := func(p string) string { return strings.Replace(p, `RUNNER~1`, `runneradmin`, 1) }
	res := Result{Creates: []etw.DirCreated{dc(1, 7, `C:\Users\runneradmin\Temp\x\Widget`), dc(1, 7, `C:\Users\runneradmin\Temp\x\Widget\docs`)}}
	Attribute(f, report.Session{}, res, long)
	if w := f.Changes[0].Creators; len(w) != 1 || w[0].PID != 7 || w[0].Partial || f.Log.Inside != 1 {
		t.Errorf("creators %+v, log %+v", w, f.Log)
	}
	if f.Changes[0].Path != `C:\Users\RUNNER~1\Temp\x\Widget` {
		t.Errorf("listed path changed: %s", f.Changes[0].Path)
	}
}
