// SPDX-License-Identifier: MIT

package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/r4d1um/regwatch/internal/hive/hivetest"
	"github.com/r4d1um/regwatch/internal/hivediff"
)

func TestEnvScope(t *testing.T) {
	for _, tc := range []struct {
		key, scope, sid string
	}{
		{`HKLM\SYSTEM\ControlSet001\Control\Session Manager\Environment`, EnvMachine, ""},
		{`hklm\system\controlset002\control\session manager\environment`, EnvMachine, ""},
		{`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, EnvMachine, ""},
		{`HKU\S-1-5-21-1-2-3-1001\Environment`, EnvUser, "S-1-5-21-1-2-3-1001"},
		{`HKCU\Environment`, EnvUser, ""},
		{`HKU\S-1-5-21-1-2-3-1001_Classes\Environment`, "", ""},
		{`HKU\S-1-5-21-1-2-3-1001\Environment\Sub`, "", ""},
		{`HKU\S-1-5-21-1-2-3-1001\Volatile Environment`, "", ""},
		{`HKLM\SYSTEM\ControlSet001\Control\Session Manager`, "", ""},
		{`HKLM\SOFTWARE\Contoso\Environment`, "", ""},
	} {
		scope, sid, ok := envScope(tc.key)
		if scope != tc.scope || sid != tc.sid || ok != (tc.scope != "") {
			t.Errorf("%s: got %q %q %v, want %q %q", tc.key, scope, sid, ok, tc.scope, tc.sid)
		}
	}
}

func TestCompareEntries(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		added, removed      []string
		reordered           bool
	}{
		{"append", `C:\a;C:\b`, `C:\a;C:\b;C:\new`, []string{`C:\new`}, nil, false},
		{"prepend", `C:\a;C:\b`, `C:\new;C:\a;C:\b`, []string{`C:\new`}, nil, false},
		{"remove", `C:\a;C:\old;C:\b`, `C:\a;C:\b`, nil, []string{`C:\old`}, false},
		{"case and slash", `C:\Tools;C:\b`, `c:\tools\;C:\b;`, nil, nil, false},
		{"empty entries", `C:\a;;C:\b;`, `C:\a;C:\b`, nil, nil, false},
		{"reorder", `C:\a;C:\b`, `C:\b;C:\a`, nil, nil, true},
		{"move to front", `C:\a;C:\b;C:\py`, `C:\py;C:\a;C:\b`, nil, nil, true},
		{"duplicate added", `C:\a;C:\b`, `C:\a;C:\b;C:\a`, nil, nil, false},
		{"drive root", `C:\;D:\x`, `C:\;D:\x\`, nil, nil, false},
		{"new variable", ``, `C:\a;C:\b`, []string{`C:\a`, `C:\b`}, nil, false},
		{"both", `%SystemRoot%;C:\old`, `%SystemRoot%;%LOCALAPPDATA%\x`, []string{`%LOCALAPPDATA%\x`}, []string{`C:\old`}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, r, re := compareEntries(tc.before, tc.after)
			if !reflect.DeepEqual(a, tc.added) || !reflect.DeepEqual(r, tc.removed) || re != tc.reordered {
				t.Fatalf("got +%q -%q reordered=%v, want +%q -%q reordered=%v", a, r, re, tc.added, tc.removed, tc.reordered)
			}
		})
	}
}

func TestEnvChangesScenario(t *testing.T) {
	kept, filtered := scenario(t)
	r := New("test", Session{ID: "s"}, nil, kept, filtered)
	got := map[string]EnvChange{}
	for _, e := range r.Environment {
		got[e.Scope+" "+e.Name] = e
	}
	if len(r.Environment) != 4 || len(got) != 4 {
		t.Fatalf("want 4 environment changes, got %+v", r.Environment)
	}

	p := got["machine Path"]
	if p.Kind != hivediff.ValueChanged || !p.List || p.New.Type != "REG_EXPAND_SZ" ||
		!reflect.DeepEqual(p.EntriesAdded, []string{`C:\Program Files\Contoso\Widget\bin`}) || p.EntriesRemoved != nil || p.Reordered {
		t.Errorf("machine Path: %+v", p)
	}
	h := got["machine CONTOSO_HOME"]
	if h.Kind != hivediff.ValueAdded || h.List || h.Old != nil || h.New.Text != `C:\Program Files\Contoso\Widget` || h.New.Type != "REG_SZ" {
		t.Errorf("CONTOSO_HOME: %+v", h)
	}
	u := got["user Path"]
	if u.SID != hivetest.SampleSID || !reflect.DeepEqual(u.EntriesAdded, []string{`%LOCALAPPDATA%\Contoso\Widget\cli`}) || u.Reordered {
		t.Errorf("user Path: %+v", u)
	}
	b := got["user WIDGET_BETA_HOME"]
	if b.Kind != hivediff.ValueDeleted || b.New != nil || b.Old.Text != `C:\Program Files\Contoso\WidgetBeta` {
		t.Errorf("WIDGET_BETA_HOME: %+v", b)
	}

	// Every variable is still a normal change (the snapshots stay the truth).
	for _, e := range r.Environment {
		found := false
		for _, c := range r.Changes {
			found = found || (c.Key == e.Key && c.Value != nil && *c.Value == e.Name)
		}
		if !found {
			t.Errorf("%s %s missing from changes", e.Scope, e.Name)
		}
	}

	var html bytes.Buffer
	if err := r.WriteHTML(&html); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Environment variables", `+ C:\Program Files\Contoso\Widget\bin`, "WIDGET_BETA_HOME", "expandable"} {
		if !strings.Contains(html.String(), want) {
			t.Errorf("report.html misses %q", want)
		}
	}
	js, _ := json.Marshal(r)
	if !strings.Contains(string(js), `"entries_added":["C:\\Program Files\\Contoso\\Widget\\bin"]`) {
		t.Errorf("report.json misses entries_added: %s", js)
	}
}

func TestEnvChangesNone(t *testing.T) {
	r := New("test", Session{ID: "s"}, nil, nil, nil)
	if r.Environment != nil {
		t.Fatal("no changes must leave environment out")
	}
	js, _ := json.Marshal(r)
	if strings.Contains(string(js), `"environment"`) {
		t.Fatal("environment must be omitted when empty")
	}
}
