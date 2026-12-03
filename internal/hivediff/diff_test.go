// SPDX-License-Identifier: MIT

package hivediff_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/r4d1um/regwatch/internal/hive"
	"github.com/r4d1um/regwatch/internal/hive/hivetest"
	"github.com/r4d1um/regwatch/internal/hivediff"
)

func parse(t *testing.T, k *hivetest.Key, opt hivetest.Options) *hive.Hive {
	t.Helper()
	h, err := hive.Parse(hivetest.Write(k, opt))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func lines(cs []hivediff.Change) string {
	var out []string
	for _, c := range cs {
		s := fmt.Sprintf("%s %s", c.Kind, c.Key)
		if c.IsValue() {
			s += fmt.Sprintf(" [%s]", c.ValueName)
		}
		if c.Nested {
			s += " nested"
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func TestDiffKinds(t *testing.T) {
	before := hivetest.K("R",
		hivetest.K("Keep", hivetest.SZ("same", "x"), hivetest.SZ("changed", "old"), hivetest.DWORD("gone", 1),
			hivetest.DWORD("retyped", 5)),
		hivetest.K("Removed", hivetest.SZ("a", "1"), hivetest.K("Child", hivetest.DWORD("b", 2))),
	)
	after := before.Clone()
	k := after.Find("Keep")
	k.SetValue(hivetest.SZ("changed", "new"))
	k.DeleteValue("gone")
	k.SetValue(hivetest.SZ("added", "y"))
	k.SetValue(hivetest.QWORD("retyped", 5))
	after.DeleteSubkey("Removed")
	after.Subkeys = append(after.Subkeys, hivetest.K("New", hivetest.SZ("", "default"), hivetest.K("Sub")))

	got, err := hivediff.Diff(parse(t, before, hivetest.Options{}), parse(t, after, hivetest.Options{ListKind: "li"}), `HKLM\SOFTWARE`)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		`value_added HKLM\SOFTWARE\Keep [added]`,
		`value_changed HKLM\SOFTWARE\Keep [changed]`,
		`value_deleted HKLM\SOFTWARE\Keep [gone]`,
		`value_changed HKLM\SOFTWARE\Keep [retyped]`,
		`key_added HKLM\SOFTWARE\New`,
		`value_added HKLM\SOFTWARE\New [] nested`,
		`key_added HKLM\SOFTWARE\New\Sub nested`,
		`key_deleted HKLM\SOFTWARE\Removed`,
		`value_deleted HKLM\SOFTWARE\Removed [a] nested`,
		`key_deleted HKLM\SOFTWARE\Removed\Child nested`,
		`value_deleted HKLM\SOFTWARE\Removed\Child [b] nested`,
	}, "\n")
	if l := lines(got); l != want {
		t.Fatalf("got:\n%s\nwant:\n%s", l, want)
	}
	if s := hivediff.Summarize(got); s != (hivediff.Summary{KeysAdded: 2, KeysDeleted: 2, ValuesAdded: 2, ValuesDeleted: 3, ValuesChanged: 2}) {
		t.Fatalf("summary %+v", s)
	}
}

func TestIdenticalHivesAndCaseInsensitivity(t *testing.T) {
	before := hivetest.K("R", hivetest.K("Contoso", hivetest.SZ("Path", "x")))
	after := hivetest.K("OTHERROOT", hivetest.K("CONTOSO", hivetest.SZ("PATH", "x")))
	// different root names and only case differences: no change
	got, err := hivediff.Diff(parse(t, before, hivetest.Options{}), parse(t, after, hivetest.Options{}), "HKLM")
	if err != nil || len(got) != 0 {
		t.Fatalf("want no changes, got %v (%v)", lines(got), err)
	}
}

func TestOnlyTimestampChangedIsNotAChange(t *testing.T) {
	before := hivetest.K("R", hivetest.K("A", hivetest.DWORD("x", 1)))
	after := before.Clone()
	after.Find("A").LastWrite = hivetest.DefaultTime.AddDate(1, 0, 0)
	got, _ := hivediff.Diff(parse(t, before, hivetest.Options{}), parse(t, after, hivetest.Options{}), "HKLM")
	if len(got) != 0 {
		t.Fatal(lines(got))
	}
}

func TestBigValuesAndManyKeys(t *testing.T) {
	before := hivetest.K("R")
	for i := 0; i < 1000; i++ {
		before.Subkeys = append(before.Subkeys, hivetest.K(fmt.Sprintf("K%04d", i)))
	}
	before.Subkeys[500].Values = []hivetest.Value{hivetest.Binary("blob", make([]byte, 50000))}
	after := before.Clone()
	after.Find("K0500").Values[0].Data[49999] = 1
	after.DeleteSubkey("K0007")
	got, err := hivediff.Diff(parse(t, before, hivetest.Options{RIChunk: 128}), parse(t, after, hivetest.Options{}), "HKLM")
	if err != nil {
		t.Fatal(err)
	}
	if l := lines(got); l != "key_deleted HKLM\\K0007\nvalue_changed HKLM\\K0500 [blob]" {
		t.Fatal(l)
	}
}

func TestScenario(t *testing.T) {
	total := 0
	for _, p := range hivetest.InstallScenario() {
		got, err := hivediff.Diff(parse(t, p.Before, hivetest.Options{}), parse(t, p.After, hivetest.Options{}), p.Mount)
		if err != nil {
			t.Fatal(err)
		}
		total += len(got)
	}
	if total < 20 {
		t.Fatalf("scenario produced only %d changes", total)
	}
}
