// SPDX-License-Identifier: MIT

package glob

import "testing"

func TestSegment(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"CONTROLSET*", "CONTROLSET001", true},
		{"CONTROLSET*", "SELECT", false},
		{"*", "", true},
		{"A?C", "ABC", true},
		{"A?C", "AC", false},
		{"*_CLASSES", "S-1-5-21-1_CLASSES", true},
		{"*TIME*", "LEASEOBTAINEDTIME", true},
		{"[X]", "[X]", true},
		{"*A*B*", "XAYBZ", true},
		{"*A*B", "XAYBZ", false},
	}
	for _, c := range cases {
		if got := Segment(c.pat, c.s); got != c.want {
			t.Errorf("Segment(%q, %q) = %v", c.pat, c.s, got)
		}
	}
}

func TestPath(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{`HKLM\A\**`, `hklm\a`, true},
		{`HKLM\A\**`, `HKLM\A\B\C`, true},
		{`HKLM\A\**`, `HKLM\AB`, false},
		{`**\*setup*.exe`, `C:\Users\ops\Downloads\WidgetSetup.exe`, true},
		{`**\*setup*.exe`, `C:\setupfiles\tool.exe`, false},
		{`C:\Windows\**\msiexec.exe`, `C:\Windows\System32\msiexec.exe`, true},
		{`**\is-*.tmp\*.tmp`, `C:\Users\ops\AppData\Local\Temp\is-AB12C.tmp\setup.tmp`, true},
	}
	for _, c := range cases {
		if got := Compile(c.pat).Match(c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v", c.pat, c.s, got)
		}
	}
}
