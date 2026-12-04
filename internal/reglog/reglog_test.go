// SPDX-License-Identifier: MIT

package reglog

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/hivediff"
	"github.com/r4d1um/regwatch/internal/reglog/reglogtest"
	"github.com/r4d1um/regwatch/internal/report"
)

var t0 = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func sec(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

func TestNormalize(t *testing.T) {
	sid := "S-1-5-21-1-2-3-1001"
	cases := map[string]string{
		`\REGISTRY\MACHINE\SOFTWARE\Contoso`:                 `HKLM\SOFTWARE\Contoso`,
		`REGISTRY\MACHINE\SYSTEM`:                            `HKLM\SYSTEM`,
		`\Registry\Machine`:                                  `HKLM`,
		`\REGISTRY\MACHINE\\SOFTWARE\\`:                      `HKLM\SOFTWARE`,
		`\REGISTRY\USER\` + sid + `\Software\Contoso`:        `HKU\` + sid + `\Software\Contoso`,
		`\REGISTRY\USER\` + sid + `\Software\Classes\.wdg`:   `HKU\` + sid + `_Classes\.wdg`,
		`\REGISTRY\USER\` + sid + `\SOFTWARE\CLASSES`:        `HKU\` + sid + `_Classes`,
		`\REGISTRY\USER\` + sid + `_Classes\CLSID`:           `HKU\` + sid + `_Classes\CLSID`,
		`\REGISTRY\USER\` + sid + `\Software\ClassesExtra\x`: `HKU\` + sid + `\Software\ClassesExtra\x`,
		`\REGISTRY\MACHINEX\Foo`:                             `REGISTRY\MACHINEX\Foo`,
		`\REGISTRY\A\{1234}\Root`:                            `REGISTRY\A\{1234}\Root`,
		`SOFTWARE\Contoso`:                                   `SOFTWARE\Contoso`,
		`Microsoft\Windows\CurrentVersion\SharedDLLs\`:       `Microsoft\Windows\CurrentVersion\SharedDLLs`,
	}
	for in, want := range cases {
		if got := normalize(in); got != want {
			t.Errorf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]bool{`\REGISTRY\MACHINE`: true, `REGISTRY\USER\x`: true, `\REGISTRY`: true,
		`SOFTWARE\REGISTRY`: false, `REGISTRYX\a`: false, ``: false} {
		if isAbs(in) != want {
			t.Errorf("isAbs(%q) = %v", in, !want)
		}
	}
}

func TestSuffix(t *testing.T) {
	p := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs`
	for tail, want := range map[string]bool{
		`CurrentVersion\SharedDLLs`: true, `currentversion\shareddlls`: true, p: true,
		`SharedDLLs`: true, `DLLs`: false, `Version\SharedDLLs`: false, ``: false, `x\` + p: false,
	} {
		if hasSuffixComp(p, tail) != want {
			t.Errorf("hasSuffixComp(%q) = %v", tail, !want)
		}
	}
	if lastComp(`HKLM\a\Bc`) != "BC" || lastComp("x") != "X" {
		t.Error("lastComp")
	}
}

func collect(c *Collector, evs []etw.RegEvent) {
	for _, e := range evs {
		c.Add(e)
	}
}

func TestCollectorResolvesPaths(t *testing.T) {
	var s reglogtest.Script
	m := s.Open(sec(1), 10, 0, `\REGISTRY\MACHINE`, false)
	k := s.Open(sec(1), 10, m, `SOFTWARE\Contoso\Widget`, true)
	s.Set(sec(1), 10, k, "Version")
	sub := s.Open(sec(1), 10, k, `Plugins`, true)
	s.Set(sec(1), 10, sub, "")
	same := s.Open(sec(1), 10, k, ``, false) // reopen the same key
	s.DeleteValue(sec(1), 10, same, "Old")
	s.Set(sec(1), 10, 0xdead, "Unknown") // handle never seen, no name
	s.Set(sec(1), 10, 0xbeef, "Named")
	s.Events[len(s.Events)-1].KeyName = `\REGISTRY\MACHINE\SYSTEM\Setup`
	s.Set(sec(1), 10, 0xcafe, "Rel")
	s.Events[len(s.Events)-1].KeyName = `CurrentVersion\Run`
	unk := s.Open(sec(1), 10, 0x7777, `Sub\Key`, true) // base never seen: partial
	s.Set(sec(1), 10, unk, "P")
	bn := s.Open(sec(1), 10, 0x8888, `Child`, true) // base unknown but named
	s.Events[len(s.Events)-1].BaseName = `\REGISTRY\USER\S-1-5-18`
	s.Set(sec(1), 10, bn, "B")
	fail := s.Open(sec(1), 10, m, `SOFTWARE\Denied`, true)
	s.Events[len(s.Events)-1].Status = 0xC0000022
	s.Set(sec(1), 10, fail, "X")
	s.Events[len(s.Events)-1].Status = 0xC0000022

	c := New()
	c.Watch(10, sec(0))
	collect(c, s.Events)
	res := c.Result()
	var got []string
	for _, w := range res.Writes {
		p := ""
		if w.Partial {
			p = "~"
		}
		got = append(got, fmt.Sprintf("%s %s%s|%s", w.Op, p, w.Key, w.Value))
	}
	want := []string{
		`create_key HKLM\SOFTWARE\Contoso\Widget|`,
		`set_value HKLM\SOFTWARE\Contoso\Widget|Version`,
		`create_key HKLM\SOFTWARE\Contoso\Widget\Plugins|`,
		`set_value HKLM\SOFTWARE\Contoso\Widget\Plugins|`,
		`delete_value HKLM\SOFTWARE\Contoso\Widget|Old`,
		`set_value ~|Unknown`,
		`set_value HKLM\SYSTEM\Setup|Named`,
		`set_value ~CurrentVersion\Run|Rel`,
		`create_key ~Sub\Key|`,
		`set_value ~Sub\Key|P`,
		`create_key HKU\S-1-5-18\Child|`,
		`set_value HKU\S-1-5-18\Child|B`,
		// the failed create and set leave nothing
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("writes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if res.Stats.Unresolved != 1 || res.Stats.Writes != len(want) || res.Stats.Events != uint64(len(s.Events)) {
		t.Errorf("stats = %+v", res.Stats)
	}
}

func TestCollectorWindowsAndReplay(t *testing.T) {
	var s reglogtest.Script
	// pid 20 writes before its start event reaches the tracker (replayed),
	// pid 30 is never watched, pid 20 is reused after it exited.
	k := s.Open(sec(2), 20, 0, `\REGISTRY\MACHINE\SOFTWARE\A`, true)
	s.Set(sec(2.1), 20, k, "early")
	s.Set(sec(2.2), 30, k, "other")
	before := s.Open(sec(0.5), 20, 0, `\REGISTRY\MACHINE\SOFTWARE\Old`, true) // older process with the same PID
	s.Set(sec(4.5), 20, k, "after-exit")                                      // replayed, dropped again by Unwatch

	c := New()
	collect(c, s.Events)
	if n := len(c.Result().Writes); n != 0 {
		t.Fatalf("%d writes before Watch", n)
	}
	c.Watch(20, sec(1.9))
	c.Watch(20, sec(1.9)) // twice: no double replay
	c.Set(sec(3), 20, k, "live")
	c.Unwatch(20, sec(4))
	c.Set(sec(5), 20, k, "reused")
	c.Watch(20, sec(6)) // new process with the same PID
	c.Set(sec(6.5), 20, k, "new")
	_ = before

	var got []string
	for _, w := range c.Result().Writes {
		got = append(got, w.Op.String()+":"+w.Value)
	}
	want := "create_key:,set_value:early,set_value:live,set_value:new"
	if strings.Join(got, ",") != want {
		t.Errorf("writes = %v, want %s", got, want)
	}
	st := c.Result().Stats
	if st.Events != 8 || st.Watched != 5 || st.Writes != 4 {
		t.Errorf("stats = %+v", st)
	}
}

// Set is a test shortcut for one set-value event.
func (c *Collector) Set(at time.Time, pid uint32, key uint64, value string) {
	c.Add(etw.RegEvent{Op: etw.RegSetValue, Time: at, PID: pid, KeyObject: key, ValueName: value})
}

func TestCollectorLimits(t *testing.T) {
	c := NewSized(4)
	c.MaxWrites, c.MaxObjects = 3, 2
	var s reglogtest.Script
	a := s.Open(sec(1), 1, 0, `\REGISTRY\MACHINE\A`, false)
	s.Open(sec(1), 1, 0, `\REGISTRY\MACHINE\B`, false)
	s.Open(sec(1), 1, 0, `\REGISTRY\MACHINE\C`, false) // second generation starts
	s.Open(sec(1), 1, 0, `\REGISTRY\MACHINE\D`, false)
	s.Open(sec(1), 1, 0, `\REGISTRY\MACHINE\E`, false) // A's generation is gone
	c.Watch(1, sec(0))
	collect(c, s.Events)
	for i := range 5 {
		c.Set(sec(2), 1, a, fmt.Sprint(i))
	}
	r := c.Result()
	if len(r.Writes) != 3 || r.Stats.Dropped != 2 || r.Writes[0].Key != "" {
		t.Errorf("writes %+v stats %+v", r.Writes, r.Stats)
	}
	// The ring keeps only the newest events of unwatched processes.
	c2 := NewSized(2)
	for i := range 5 {
		c2.Set(sec(1), 7, 0x1, fmt.Sprint(i))
	}
	c2.Watch(7, sec(0))
	var vals []string
	for _, w := range c2.Result().Writes {
		vals = append(vals, w.Value)
	}
	if strings.Join(vals, ",") != "3,4" {
		t.Errorf("replayed %v, want 3,4", vals)
	}
	c3 := NewSized(0)
	c3.Set(sec(1), 7, 0x1, "x")
	c3.Watch(7, sec(0))
	if len(c3.Result().Writes) != 0 {
		t.Error("no ring, but replayed")
	}
}

func sp(s string) *string { return &s }

func TestAttribute(t *testing.T) {
	r := &report.Report{
		Session: report.Session{Processes: []report.Process{
			{PID: 10, Image: `C:\setup.exe`, Started: sec(0), Exited: sec(50)},
			{PID: 11, Image: `C:\Windows\System32\reg.exe`, Started: sec(2), Exited: sec(3)},
			{PID: 11, Image: `C:\later.exe`, Started: sec(60)},
		}},
		Changes: []report.Change{
			{Kind: hivediff.KeyAdded, Key: `HKLM\SOFTWARE\Contoso\Widget`},
			{Kind: hivediff.ValueAdded, Key: `HKLM\SOFTWARE\Contoso\Widget`, Value: sp("Version")},
			{Kind: hivediff.ValueChanged, Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs`, Value: sp("core.dll")},
			{Kind: hivediff.ValueDeleted, Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, Value: sp("Old")},
			{Kind: hivediff.KeyDeleted, Key: `HKLM\SOFTWARE\Contoso\WidgetBeta`},
			{Kind: hivediff.ValueAdded, Key: `HKLM\SOFTWARE\Contoso\Other`, Value: sp("Version")},
			{Kind: hivediff.ValueAdded, Key: `HKLM\SOFTWARE\Contoso\Widget`, Value: sp("")},
		},
		Noise: []report.Change{
			{Kind: hivediff.ValueChanged, Key: `HKLM\SOFTWARE\Microsoft\Cryptography\RNG`, Value: sp("Seed"), Noise: "rng"},
		},
	}
	res := Result{Writes: []Write{
		{Time: sec(1), PID: 10, Op: etw.RegCreateKey, Key: `HKLM\SOFTWARE\Contoso\Widget`},
		{Time: sec(1), PID: 10, Op: etw.RegSetValue, Key: `hklm\software\contoso\widget`, Value: "version"},
		{Time: sec(2.5), PID: 11, Op: etw.RegSetValue, Key: `HKLM\SOFTWARE\Contoso\Widget`, Value: "Version"},
		{Time: sec(1), PID: 10, Op: etw.RegSetValue, Key: `HKLM\SOFTWARE\Contoso\Widget`, Value: "Version"},
		{Time: sec(1), PID: 10, Op: etw.RegSetValue, Key: `CurrentVersion\SharedDLLs`, Partial: true, Value: "core.dll"},
		{Time: sec(1), PID: 10, Op: etw.RegSetValue, Key: `Version\SharedDLLs`, Partial: true, Value: "core.dll"}, // wrong component
		{Time: sec(1), PID: 10, Op: etw.RegDeleteValue, Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, Value: "Old"},
		{Time: sec(1), PID: 10, Op: etw.RegSetValue, Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, Value: "Old"}, // set, not delete
		{Time: sec(1), PID: 10, Op: etw.RegDeleteKey, Key: `HKLM\SOFTWARE\Contoso\WidgetBeta`},
		{Time: sec(1), PID: 10, Op: etw.RegSetValue, Key: ``, Partial: true, Value: "Version"}, // unknown key: never matched
		{Time: sec(1), PID: 10, Op: etw.RegSetValue, Key: `HKLM\SOFTWARE\Microsoft\Cryptography\RNG`, Value: "Seed"},
	}, Stats: Stats{Events: 99, Watched: 50, Writes: 11, Unresolved: 1, Dropped: 2, EventsLost: 3, BuffersLost: 1}}
	Attribute(r, res)

	w := func(c report.Change) string {
		var parts []string
		for _, x := range c.Writers {
			s := fmt.Sprintf("%d %s x%d", x.PID, x.Image, x.Count)
			if x.Partial {
				s += " partial"
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, "; ")
	}
	want := []string{
		`10 C:\setup.exe x1`,
		`10 C:\setup.exe x2; 11 C:\Windows\System32\reg.exe x1`,
		`10 C:\setup.exe x1 partial`,
		`10 C:\setup.exe x1`,
		`10 C:\setup.exe x1`,
		``,
		``,
	}
	for i, c := range r.Changes {
		if got := w(c); got != want[i] {
			t.Errorf("change %d (%s %s): writers %q, want %q", i, c.Kind, c.Key, got, want[i])
		}
	}
	if got := w(r.Noise[0]); got != `10 C:\setup.exe x1` {
		t.Errorf("noise writers %q", got)
	}
	l := r.RegistryLog
	if l == nil || l.Events != 99 || l.WatchedEvents != 50 || l.Writes != 11 || l.Attributed != 8 ||
		l.Unresolved != 1 || l.Dropped != 2 || l.EventsLost != 3 || l.BuffersLost != 1 || len(l.Unmatched) != 3 {
		t.Fatalf("log = %+v", l)
	}
	u := l.Unmatched[1]
	if u.Op != "set_value" || u.Value == nil || *u.Value != "Old" || u.PID != 10 {
		t.Errorf("unmatched[1] = %+v", u)
	}
	if l.Unmatched[0].Key != `Version\SharedDLLs` || !l.Unmatched[0].Partial {
		t.Errorf("unmatched[0] = %+v", l.Unmatched[0])
	}

	// A later process that reused PID 11 gets its own image.
	if got := imageOf(11, sec(70), r.Session.Processes); got != `C:\later.exe` {
		t.Errorf("imageOf reused pid = %q", got)
	}
	if got := imageOf(99, sec(1), r.Session.Processes); got != "" {
		t.Errorf("imageOf unknown = %q", got)
	}
}

func TestAttributeEmpty(t *testing.T) {
	r := &report.Report{}
	Attribute(r, Result{})
	if r.RegistryLog == nil || r.RegistryLog.Writes != 0 || r.RegistryLog.Unmatched != nil {
		t.Errorf("log = %+v", r.RegistryLog)
	}
}

func TestStartAndFinish(t *testing.T) {
	evs := reglogtest.InstallScenario(t0)
	l, err := Start(reglogtest.Source{Events: evs, Lost: 4}.New(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	l.Watch(reglogtest.PIDSetup, t0)
	l.Unwatch(reglogtest.PIDSetup, sec(80))
	res, err := l.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.EventsLost != 4 || res.Stats.Writes == 0 || res.Stats.Events != uint64(len(evs)) {
		t.Errorf("stats = %+v", res.Stats)
	}
	for _, w := range res.Writes {
		if w.PID != reglogtest.PIDSetup {
			t.Errorf("write of pid %d", w.PID)
		}
	}

	boom := errors.New("access denied")
	if _, err := Start(reglogtest.Source{Err: boom}.New(), time.Second); !errors.Is(err, boom) {
		t.Errorf("failing source: %v", err)
	}
	if _, err := Start(func(func(), func(etw.RegistryStats)) etw.RegistrySource { return never{} }, 50*time.Millisecond); err == nil ||
		!strings.Contains(err.Error(), "not ready") {
		t.Errorf("slow source: %v", err)
	}
}

type never struct{}

func (never) Run(ctx context.Context, _ func(etw.RegEvent)) error {
	<-ctx.Done()
	return nil
}
