// SPDX-License-Identifier: MIT

package folders

import (
	"io/fs"
	"syscall"
)

// dirLink reports whether a reparse point is a folder (junction, folder
// symlink, mount point): its attributes carry FILE_ATTRIBUTE_DIRECTORY.
func dirLink(_ string, d fs.DirEntry) bool {
	fi, err := d.Info()
	if err != nil {
		return false
	}
	a, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	return ok && a.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0
}
