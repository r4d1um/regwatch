// SPDX-License-Identifier: MIT

package logring

import (
	"strings"
	"testing"
)

func TestRingKeepsLastLines(t *testing.T) {
	var out strings.Builder
	r := New(3, &out)
	if len(r.Lines()) != 0 {
		t.Fatal("new ring not empty")
	}
	for i := 1; i <= 5; i++ {
		r.Printf("line %d\n", i)
	}
	got := r.Lines()
	if len(got) != 3 || got[0].Text != "line 3" || got[2].Text != "line 5" {
		t.Errorf("lines = %+v", got)
	}
	if strings.Count(out.String(), "\n") != 5 || !strings.Contains(out.String(), " line 1\n") {
		t.Errorf("writer got %q", out.String())
	}
}
