// SPDX-License-Identifier: MIT

// Package folders finds the folders a session created or deleted, the same
// way the registry side works: a listing of all folders below the configured
// roots before the session and another one after it, compared offline.
//
// Only folder paths are recorded in the first listing (as 64-bit hashes in
// memory plus a gzip list file on disk for deletions), so a whole system
// drive fits in a few megabytes. New folders are reported topmost only, with
// the number of files, subfolders and bytes inside, which is what a later
// cleanup needs. Reparse points (junctions, symbolic links, mount points) are
// never followed. Folders that cannot be read are skipped on both sides, so
// an access problem never looks like a new or deleted tree.
//
// Paths in this package always use backslashes; Lister implementations
// convert them to the platform's form.
package folders

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/r4d1um/regwatch/internal/glob"
)

// Entry is one item of a folder.
type Entry struct {
	Name string
	Dir  bool // a folder (also set for a link to a folder)
	Link bool // a reparse point: never followed
	// Size returns the file size; nil means 0. Only called for files
	// inside new folders, so listers can make it lazy.
	Size func() int64
}

// Lister reads one folder.
type Lister interface {
	// List returns the entries of dir. A missing folder gives an error
	// wrapping fs.ErrNotExist; any other error counts as "denied".
	List(dir string) ([]Entry, error)
}

// Config says what to scan.
type Config struct {
	Roots   []string // folders to scan, environment variables already expanded
	Exclude []string // glob patterns (see package glob) of folders to leave out with everything below
}

// ErrLimit is returned when a listing did not finish in time.
var ErrLimit = errors.New("folder listing took longer than the limit")

// MaxSamples is how many unreadable folders a result names; the rest are counted.
const MaxSamples = 20

// Expand replaces %NAME% with getenv(NAME), as cmd.exe does. Unknown or
// empty variables stay as written, so a mistake is visible.
func Expand(s string, getenv func(string) string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			break
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			break
		}
		name := s[i+1 : i+1+j]
		if v := getenv(name); name != "" && v != "" {
			b.WriteString(s[:i])
			b.WriteString(v)
		} else {
			b.WriteString(s[:i+2+j])
		}
		s = s[i+2+j:]
	}
	b.WriteString(s)
	return b.String()
}

// CleanRoot removes trailing backslashes but keeps a drive root ("C:\").
func CleanRoot(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	t := strings.TrimRight(p, `\`)
	switch {
	case t == "":
		return `\`
	case len(t) == 2 && t[1] == ':':
		return t + `\`
	}
	return t
}

// Join appends a name to a folder path.
func Join(dir, name string) string {
	if strings.HasSuffix(dir, `\`) {
		return dir + name
	}
	return dir + `\` + name
}

// Under reports whether p is dir or below it (case-insensitive).
func Under(p, dir string) bool {
	if len(p) < len(dir) || !strings.EqualFold(p[:len(dir)], dir) {
		return false
	}
	return len(p) == len(dir) || strings.HasSuffix(dir, `\`) || p[len(dir)] == '\\'
}

func hash(p string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(strings.ToUpper(p)))
	return h.Sum64()
}

type set []uint64 // sorted

func (s set) has(h uint64) bool {
	_, ok := slices.BinarySearch(s, h)
	return ok
}

func newSet(hs []uint64) set {
	slices.Sort(hs)
	return set(slices.Compact(hs))
}

// Stats describes one listing.
type Stats struct {
	Dirs         int           // folders listed
	Denied       int           // folders that could not be read (skipped with their subtree)
	DeniedSample []string      // up to MaxSamples of them
	Took         time.Duration // time the listing took
}

func (s *Stats) deny(p string) {
	s.Denied++
	if len(s.DeniedSample) < MaxSamples {
		s.DeniedSample = append(s.DeniedSample, p)
	}
}

// Listing is the first listing of a session.
type Listing struct {
	cfg    Config
	ex     []glob.Pattern
	dirs   set
	denied set
	file   string
	Stats  Stats
}

func compile(cfg Config) []glob.Pattern {
	ex := make([]glob.Pattern, 0, len(cfg.Exclude))
	for _, e := range cfg.Exclude {
		if strings.TrimSpace(e) != "" {
			ex = append(ex, glob.Compile(e))
		}
	}
	return ex
}

func excluded(ex []glob.Pattern, p string) bool {
	segs := strings.Split(strings.ToUpper(strings.Trim(p, `\`)), `\`)
	for _, e := range ex {
		if e.MatchSegments(segs) {
			return true
		}
	}
	return false
}

func roots(cfg Config) []string {
	out := make([]string, 0, len(cfg.Roots))
	for _, r := range cfg.Roots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		r = CleanRoot(r)
		dup := false
		for _, o := range out {
			if Under(r, o) {
				dup = true // nested in another root: already covered
			}
		}
		if !dup {
			out = append(out, r)
		}
	}
	return out
}

// walk visits every folder below the roots in pre-order (a folder's subtree
// follows it directly), children sorted case-insensitively. visit gets the
// folder's entries (nil when it could not be read, with readErr set) and
// returns which child folders to descend into; it is not called for missing
// roots.
func walk(ctx context.Context, l Lister, cfg Config, ex []glob.Pattern,
	visit func(p string, entries []Entry, readErr error) (descend []string, err error)) error {
	rs := roots(cfg)
	stack := make([]string, 0, 64)
	for i := len(rs) - 1; i >= 0; i-- {
		stack = append(stack, rs[i])
	}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return ErrLimit
			}
			return err
		}
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if excluded(ex, p) {
			continue
		}
		entries, err := l.List(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue // a missing root, or a folder deleted while we walk
		}
		if err != nil {
			entries = nil
		}
		kids, verr := visit(p, entries, err)
		if verr != nil {
			return verr
		}
		for i := len(kids) - 1; i >= 0; i-- {
			stack = append(stack, kids[i])
		}
	}
	return nil
}

// subdirs returns the child folders to descend into, sorted.
func subdirs(p string, entries []Entry, ex []glob.Pattern) []string {
	var out []string
	for _, e := range entries {
		if e.Dir && !e.Link {
			c := Join(p, e.Name)
			if !excluded(ex, c) {
				out = append(out, c)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToUpper(out[i]) < strings.ToUpper(out[j]) })
	return out
}

// Before takes the first listing. The folder list is written to file
// (gzip, one path per line, pre-order) for finding deleted folders later.
// It returns ErrLimit when ctx's deadline passes first.
func Before(ctx context.Context, l Lister, cfg Config, file string) (*Listing, error) {
	start := time.Now()
	ls := &Listing{cfg: cfg, ex: compile(cfg), file: file}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return nil, err
	}
	f, err := os.Create(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	bw := bufio.NewWriterSize(f, 1<<16)
	zw, _ := gzip.NewWriterLevel(bw, gzip.BestSpeed)
	var dirs, denied []uint64
	err = walk(ctx, l, cfg, ls.ex, func(p string, entries []Entry, readErr error) ([]string, error) {
		h := hash(p)
		dirs = append(dirs, h)
		ls.Stats.Dirs++
		if _, err := zw.Write([]byte(p + "\n")); err != nil {
			return nil, err
		}
		if readErr != nil {
			denied = append(denied, h)
			ls.Stats.deny(p)
			return nil, nil
		}
		return subdirs(p, entries, ls.ex), nil
	})
	if err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	ls.dirs, ls.denied = newSet(dirs), newSet(denied)
	ls.Stats.Took = time.Since(start)
	return ls, nil
}

// Folder is a new or deleted folder (topmost only).
type Folder struct {
	Path  string
	Files int   // files inside, all levels (new folders only)
	Dirs  int   // folders inside, all levels
	Bytes int64 // size of the files (new folders only)
}

// Result is the comparison of two listings.
type Result struct {
	Added   []Folder
	Deleted []Folder
	Before  Stats
	After   Stats
	// Incomplete is set when the second listing hit the limit: Added
	// holds what was found until then and Deleted is empty.
	Incomplete bool
}

// Compare takes the second listing and compares it with the first. On
// ErrLimit it returns the partial result with Incomplete set and no error.
func (b *Listing) Compare(ctx context.Context, l Lister) (Result, error) {
	start := time.Now()
	res := Result{Before: b.Stats}
	var seen []uint64
	var deniedAfter []string
	err := walk(ctx, l, b.cfg, b.ex, func(p string, entries []Entry, readErr error) ([]string, error) {
		h := hash(p)
		res.After.Dirs++
		seen = append(seen, h)
		switch {
		case readErr != nil:
			res.After.deny(p)
			deniedAfter = append(deniedAfter, p)
			return nil, nil
		case b.denied.has(h):
			return nil, nil // unknown before: whatever is inside is not compared
		case !b.dirs.has(h):
			f, err := measure(ctx, l, p, entries, b.ex, &res.After)
			if err != nil {
				return nil, err
			}
			res.Added = append(res.Added, f)
			return nil, nil
		}
		return subdirs(p, entries, b.ex), nil
	})
	res.After.Took = time.Since(start)
	if errors.Is(err, ErrLimit) {
		res.Incomplete = true
		return res, nil
	}
	if err != nil {
		return res, err
	}
	after := newSet(seen)
	res.Deleted, err = deleted(b.file, after, deniedAfter)
	return res, err
}

// measure counts what a new folder holds. Unreadable folders inside are
// counted as denied and left out of the totals.
func measure(ctx context.Context, l Lister, top string, entries []Entry, ex []glob.Pattern, st *Stats) (Folder, error) {
	f := Folder{Path: top}
	add := func(p string, es []Entry) []string {
		for _, e := range es {
			if e.Dir {
				continue
			}
			f.Files++
			if e.Size != nil {
				f.Bytes += e.Size()
			}
		}
		return subdirs(p, es, ex)
	}
	stack := add(top, entries)
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return f, ErrLimit
			}
			return f, err
		}
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		es, err := l.List(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		f.Dirs++
		st.Dirs++
		if err != nil {
			st.deny(p)
			continue
		}
		stack = append(stack, add(p, es)...)
	}
	return f, nil
}

// deleted streams the first listing and returns the topmost folders that are
// gone, skipping everything below folders the second listing could not read.
func deleted(file string, after set, deniedAfter []string) ([]Folder, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<16))
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var out []Folder
	for sc.Scan() {
		p := sc.Text()
		if n := len(out); n > 0 && Under(p, out[n-1].Path) {
			out[n-1].Dirs++
			continue
		}
		if after.has(hash(p)) {
			continue
		}
		skip := false
		for _, d := range deniedAfter {
			if Under(p, d) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, Folder{Path: p})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return out, nil
}

// Remove deletes the list file of the first listing.
func (b *Listing) Remove() error { return os.Remove(b.file) }
