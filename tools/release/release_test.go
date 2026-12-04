// SPDX-License-Identifier: MIT

package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"0.1.0\n":      "0.1.0",
		" 1.20.3 \r\n": "1.20.3",
		"0.2.0-rc.1":   "0.2.0-rc.1",
	} {
		got, err := parseVersion(in)
		if err != nil || got != want {
			t.Errorf("parseVersion(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "v0.1.0", "0.1", "01.0.0", "0.1.0\n0.2.0", "0.1.0 beta"} {
		if _, err := parseVersion(bad); err == nil {
			t.Errorf("parseVersion(%q) accepted", bad)
		}
	}
	if !isPrerelease("0.2.0-rc.1") || isPrerelease("0.2.0") {
		t.Error("isPrerelease")
	}
}

const sampleChangelog = `# Changelog

## Unreleased

- Not yet.

## 0.2.0 - 2027-01-10

- Phone layout.
- Fix: something.

## 0.1.0

- First release.
`

func TestReleaseNotes(t *testing.T) {
	got, err := releaseNotes(sampleChangelog, "0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if want := "- Phone layout.\n- Fix: something.\n"; got != want {
		t.Errorf("0.2.0 notes = %q, want %q", got, want)
	}
	if got, _ := releaseNotes(sampleChangelog, "0.1.0"); got != "- First release.\n" {
		t.Errorf("0.1.0 notes = %q", got)
	}
	if _, err := releaseNotes(sampleChangelog, "0.3.0"); err == nil {
		t.Error("missing section accepted")
	}
	// "0.1" must not match the "0.1.0" heading.
	if _, err := releaseNotes(sampleChangelog, "0.1"); err == nil {
		t.Error("prefix of a version matched")
	}
	if _, err := releaseNotes("## 0.4.0\n\n## 0.3.0\n- x\n", "0.4.0"); err == nil {
		t.Error("empty section accepted")
	}
}

func TestWriteZipReproducible(t *testing.T) {
	files := []file{{"regwatch.exe", []byte("MZ fake")}, {"LICENSE", []byte("MIT")}}
	stamp := time.Date(2026, 12, 4, 5, 58, 46, 0, time.UTC)
	var a, b bytes.Buffer
	if err := writeZip(&a, "pkg", files, stamp); err != nil {
		t.Fatal(err)
	}
	// Reversed input order must give the same bytes.
	if err := writeZip(&b, "pkg", []file{files[1], files[0]}, stamp); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("zip depends on input order")
	}
	zr, err := zip.NewReader(bytes.NewReader(a.Bytes()), int64(a.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
		if !f.Modified.Equal(stamp) {
			t.Errorf("%s time %v", f.Name, f.Modified)
		}
	}
	if got := strings.Join(names, ","); got != "pkg/LICENSE,pkg/regwatch.exe" {
		t.Errorf("entries %s", got)
	}
	if err := writeZip(io.Discard, "pkg", append(files, files[0]), stamp); err == nil {
		t.Error("duplicate entry accepted")
	}
}

func TestSHA256Sums(t *testing.T) {
	got := sha256Sums(map[string][]byte{"b.zip": []byte("b"), "a.zip": nil})
	want := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.zip\n" +
		"3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d  b.zip\n"
	if got != want {
		t.Errorf("got\n%s", got)
	}
}

// TestRepoVersion keeps VERSION and CHANGELOG.md of this repository in
// step, so a broken release is caught in every pull request.
func TestRepoVersion(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := parseVersion(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	cl, err := os.ReadFile(filepath.Join(root, "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := releaseNotes(string(cl), v); err != nil {
		t.Fatal(err)
	}
}
