// SPDX-License-Identifier: MIT

package report

import (
	"github.com/r4d1um/regwatch/internal/folders"
)

// NewFolders builds the folder section from a comparison. Folders matching
// a noise rule go to Noise, like registry noise.
func NewFolders(roots, exclude []string, res folders.Result, f *folders.Filter) *Folders {
	out := &Folders{
		Roots: roots, Exclude: exclude,
		Before:     listing(res.Before),
		After:      listing(res.After),
		Incomplete: res.Incomplete,
		Changes:    []FolderChange{},
		Noise:      []FolderChange{},
	}
	add := func(kind string, fs []folders.Folder) {
		for _, x := range fs {
			c := FolderChange{Kind: kind, Path: x.Path, Files: x.Files, Dirs: x.Dirs, Bytes: x.Bytes}
			if rule, ok := f.Match(x.Path); ok {
				c.Noise = rule
				out.Noise = append(out.Noise, c)
			} else {
				out.Changes = append(out.Changes, c)
			}
		}
	}
	add(FolderAdded, res.Added)
	add(FolderDeleted, res.Deleted)
	return out
}

func listing(s folders.Stats) FolderListing {
	return FolderListing{Dirs: s.Dirs, Denied: s.Denied, DeniedSample: s.DeniedSample, Seconds: s.Took.Seconds()}
}
