// SPDX-License-Identifier: MIT

//go:build !windows

package folders

import (
	"io/fs"
	"os"
)

// dirLink reports whether a symbolic link points to a folder (only used in
// tests on other platforms). The link is still never followed by the walk.
func dirLink(dir string, d fs.DirEntry) bool {
	fi, err := os.Stat(native(Join(dir, d.Name())))
	return err == nil && fi.IsDir()
}
