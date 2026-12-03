// SPDX-License-Identifier: MIT

package noise

import (
	"testing"

	"github.com/r4d1um/regwatch/internal/hivediff"
)

func TestRules(t *testing.T) {
	f, err := New([]Rule{
		{Name: "bam", Key: `HKEY_LOCAL_MACHINE\SYSTEM\ControlSet*\Services\bam\**`},
		{Name: "lease", Key: `HKLM\SYSTEM\**\Interfaces\*`, Value: "Lease*"},
		{Name: "default", Key: `HKU\*\Software\X`, Value: "(Default)"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		c    hivediff.Change
		want string
	}{
		{hivediff.Change{Kind: hivediff.KeyAdded, Key: `HKLM\SYSTEM\ControlSet001\Services\bam`}, "bam"},
		{hivediff.Change{Kind: hivediff.ValueChanged, Key: `hklm\system\controlset002\services\BAM\State\UserSettings\S-1`, ValueName: "x"}, "bam"},
		{hivediff.Change{Kind: hivediff.KeyAdded, Key: `HKLM\SYSTEM\ControlSet001\Services\bamx`}, ""},
		{hivediff.Change{Kind: hivediff.ValueChanged, Key: `HKLM\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Interfaces\{1}`, ValueName: "LeaseObtainedTime"}, "lease"},
		{hivediff.Change{Kind: hivediff.ValueChanged, Key: `HKLM\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Interfaces\{1}`, ValueName: "IPAddress"}, ""},
		{hivediff.Change{Kind: hivediff.KeyAdded, Key: `HKLM\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Interfaces\{1}`}, ""}, // value rule never matches keys
		{hivediff.Change{Kind: hivediff.ValueAdded, Key: `HKU\S-1\Software\X`, ValueName: ""}, "default"},
		{hivediff.Change{Kind: hivediff.ValueAdded, Key: `HKU\S-1\Software\X`, ValueName: "named"}, ""},
	}
	for _, c := range cases {
		r, ok := f.Match(c.c)
		if got := map[bool]string{true: r.Name}[ok]; got != c.want {
			t.Errorf("%s [%s]: got %q want %q", c.c.Key, c.c.ValueName, got, c.want)
		}
	}
}

func TestSplitKeepsNestedWithTopKey(t *testing.T) {
	f, _ := New([]Rule{{Name: "child-only", Key: `HKLM\A\B`}})
	changes := []hivediff.Change{
		{Kind: hivediff.KeyAdded, Key: `HKLM\A`},
		{Kind: hivediff.KeyAdded, Key: `HKLM\A\B`, Nested: true}, // matches, but its parent is kept
		{Kind: hivediff.KeyAdded, Key: `HKLM\A\B\C`, Nested: true},
		{Kind: hivediff.KeyAdded, Key: `HKLM\A\B`}, // a top-level change on its own is filtered
		{Kind: hivediff.ValueAdded, Key: `HKLM\A\B`, ValueName: "v", Nested: true},
		{Kind: hivediff.ValueAdded, Key: `HKLM\AB`, ValueName: "v"},
	}
	kept, filtered := f.Split(changes)
	if len(kept) != 4 || len(filtered) != 2 {
		t.Fatalf("kept %d filtered %d", len(kept), len(filtered))
	}
	if filtered[1].Noise != "child-only" || kept[3].Key != `HKLM\AB` {
		t.Fatalf("%+v %+v", filtered, kept)
	}
}

func TestDefaultsCompileAndEmptyRuleFails(t *testing.T) {
	if _, err := New(Defaults()); err != nil {
		t.Fatal(err)
	}
	if _, err := New([]Rule{{Name: "x"}}); err == nil {
		t.Fatal("empty key pattern must fail")
	}
}
