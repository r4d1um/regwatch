// SPDX-License-Identifier: MIT

// Command samplehives writes the sample install scenario as real hive files
// (before/after per hive) plus expected.json, a flat dump of their content.
// CI reads those files with an independent parser (tools/crosscheck.py) to
// prove that the test hives - and therefore the parser tests - match the
// real regf format, not just our own reading of it.
//
//	go run ./tools/samplehives -out testdata/sample
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/r4d1um/regwatch/internal/hive/hivetest"
)

type entry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Type  uint32 `json:"type"`
	Data  string `json:"data"` // hex
}

func main() {
	out := flag.String("out", "sample-hives", "output directory")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err)
	}
	expected := map[string][]entry{}
	for _, p := range hivetest.InstallScenario() {
		for side, k := range map[string]*hivetest.Key{"before": p.Before, "after": p.After} {
			name := strings.TrimSuffix(p.File, ".hiv") + "-" + side + ".hiv"
			if err := os.WriteFile(filepath.Join(*out, name), hivetest.Write(k, hivetest.Options{}), 0o644); err != nil {
				fail(err)
			}
			var es []entry
			flatten(k, "", &es)
			expected[name] = es
		}
	}
	b, err := json.MarshalIndent(expected, "", " ")
	if err != nil {
		fail(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "expected.json"), b, 0o644); err != nil {
		fail(err)
	}
	fmt.Println("sample hives written to", *out)
}

func flatten(k *hivetest.Key, path string, out *[]entry) {
	*out = append(*out, entry{Key: path})
	for _, v := range k.Values {
		*out = append(*out, entry{Key: path, Value: v.Name, Type: v.Type, Data: hex.EncodeToString(v.Data)})
	}
	for _, s := range k.Subkeys {
		p := s.Name
		if path != "" {
			p = path + `\` + s.Name
		}
		flatten(s, p, out)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "samplehives:", err)
	os.Exit(1)
}
