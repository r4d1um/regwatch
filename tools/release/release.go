// SPDX-License-Identifier: MIT

package main

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
)

// versionRe accepts X.Y.Z with an optional pre-release suffix (0.2.0-rc.1).
var versionRe = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)

// parseVersion returns the version from the content of the VERSION file.
func parseVersion(content string) (string, error) {
	v := strings.TrimSpace(content)
	if strings.ContainsAny(v, "\r\n") {
		return "", fmt.Errorf("VERSION must hold one line, got %q", v)
	}
	if !versionRe.MatchString(v) {
		return "", fmt.Errorf("VERSION %q is not X.Y.Z or X.Y.Z-pre", v)
	}
	return v, nil
}

// isPrerelease reports whether v has a pre-release suffix.
func isPrerelease(v string) bool { return strings.Contains(v, "-") }

// releaseNotes returns the body of the "## <version>" section of a
// CHANGELOG (up to the next "## " heading). The heading may carry a suffix
// after a space, e.g. "## 0.1.0 - 2026-12-04". An empty section is an error:
// every release must say what changed.
func releaseNotes(changelog, version string) (string, error) {
	var (
		found bool
		body  []string
	)
	sc := bufio.NewScanner(strings.NewReader(changelog))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \t\r")
		if strings.HasPrefix(line, "## ") {
			if found {
				break
			}
			title := strings.TrimPrefix(line, "## ")
			if title == version || strings.HasPrefix(title, version+" ") {
				found = true
			}
			continue
		}
		if found {
			body = append(body, line)
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("CHANGELOG.md has no \"## %s\" section", version)
	}
	notes := strings.Trim(strings.Join(body, "\n"), "\n")
	if strings.TrimSpace(notes) == "" {
		return "", fmt.Errorf("the \"## %s\" section in CHANGELOG.md is empty", version)
	}
	return notes + "\n", nil
}

// file is one entry of a release package.
type file struct {
	Name string // path inside the archive, slash-separated
	Data []byte
}

// writeZip writes files under dir/ into a zip. The output depends only on
// the input: entries are sorted, every entry gets the same time and mode,
// so the same commit and toolchain give a byte-identical package.
func writeZip(w io.Writer, dir string, files []file, mtime time.Time) error {
	sorted := append([]file(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	zw := zip.NewWriter(w)
	for i, f := range sorted {
		if i > 0 && f.Name == sorted[i-1].Name {
			return fmt.Errorf("duplicate entry %s", f.Name)
		}
		h := &zip.FileHeader{Name: dir + "/" + f.Name, Method: zip.Deflate, Modified: mtime.UTC()}
		h.SetMode(0o644)
		if strings.HasSuffix(f.Name, ".exe") {
			h.SetMode(0o755)
		}
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		if _, err := fw.Write(f.Data); err != nil {
			return err
		}
	}
	return zw.Close()
}

// sha256Sums formats sums in the sha256sum(1) format, sorted by name.
func sha256Sums(blobs map[string][]byte) string {
	names := make([]string, 0, len(blobs))
	for n := range blobs {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		s := sha256.Sum256(blobs[n])
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(s[:]), n)
	}
	return b.String()
}
