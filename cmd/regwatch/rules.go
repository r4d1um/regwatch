// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"io"

	"github.com/r4d1um/regwatch/internal/noise"
)

func writeRulesJSON(w io.Writer, rules []noise.Rule) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rules)
}
