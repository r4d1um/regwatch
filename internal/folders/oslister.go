// SPDX-License-Identifier: MIT

package folders

import (
	"io/fs"
	"os"
	"strings"
)

// OS lists folders of the local file system.
type OS struct{}

// List implements Lister.
func (OS) List(dir string) ([]Entry, error) {
	des, err := os.ReadDir(native(dir))
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(des))
	for _, d := range des {
		e := Entry{Name: d.Name()}
		switch t := d.Type(); {
		case t == fs.ModeDir:
			e.Dir = true
		case t&(fs.ModeSymlink|fs.ModeIrregular) != 0:
			// Junctions, symbolic links, mount points and other reparse
			// points: never followed. A link to a folder is not a file.
			e.Link = true
			e.Dir = t&fs.ModeDir != 0 || dirLink(dir, d)
		}
		if !e.Dir {
			d := d
			e.Size = func() int64 {
				fi, err := d.Info()
				if err != nil {
					return 0
				}
				return fi.Size()
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// FromNative converts a platform path to the backslash form of this package.
func FromNative(p string) string {
	if os.PathSeparator == '/' {
		return strings.ReplaceAll(p, "/", `\`)
	}
	return p
}

func native(p string) string {
	if os.PathSeparator == '/' {
		return strings.ReplaceAll(p, `\`, "/")
	}
	return p
}
