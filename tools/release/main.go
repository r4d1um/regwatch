// SPDX-License-Identifier: MIT

// Command release checks the version and changelog and builds the release
// packages. CI runs it on every pull request that touches the release files
// (as a dry run) and on main, where the workflow then creates the tag
// v<VERSION> and the GitHub release if that tag does not exist yet.
//
//	go run ./tools/release -check            # VERSION + CHANGELOG only
//	go run ./tools/release -out dist         # build zips, SHA256SUMS, notes.md
//
// VERSION (repository root) is the only place the version is written down;
// release builds get it through -ldflags "-X main.version=...", every other
// build reports "dev". The packages are reproducible: same commit and Go
// version give byte-identical zips (entry time = -mtime, the commit time).
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

// archs are the Windows architectures that get a package. 386 is left out:
// the ETW consumer is 64-bit only.
var archs = []string{"amd64", "arm64"}

// extra are the files that go into every package next to regwatch.exe.
var extra = []struct{ src, name string }{
	{"LICENSE", "LICENSE"},
	{"README.md", "README.md"},
	{"CHANGELOG.md", "CHANGELOG.md"},
	{"scripts/Install-RegWatch.ps1", "Install-RegWatch.ps1"},
}

func main() {
	root := flag.String("root", ".", "repository root")
	out := flag.String("out", "dist", "output folder for the packages")
	check := flag.Bool("check", false, "only check VERSION and CHANGELOG.md")
	mtime := flag.Int64("mtime", 0, "entry time in the zips as Unix seconds (default: SOURCE_DATE_EPOCH or 0)")
	flag.Parse()
	if err := run(*root, *out, *check, *mtime); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(root, out string, check bool, mtime int64) error {
	raw, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil {
		return err
	}
	version, err := parseVersion(string(raw))
	if err != nil {
		return err
	}
	cl, err := os.ReadFile(filepath.Join(root, "CHANGELOG.md"))
	if err != nil {
		return err
	}
	notes, err := releaseNotes(string(cl), version)
	if err != nil {
		return err
	}
	fmt.Printf("version %s (prerelease: %t), %d bytes of release notes\n", version, isPrerelease(version), len(notes))
	if check {
		return nil
	}

	if mtime == 0 {
		if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
			if mtime, err = strconv.ParseInt(s, 10, 64); err != nil {
				return fmt.Errorf("SOURCE_DATE_EPOCH: %w", err)
			}
		}
	}
	stamp := time.Unix(mtime, 0)
	if mtime == 0 {
		stamp = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC) // earliest zip time
	}

	var common []file
	for _, e := range extra {
		b, err := os.ReadFile(filepath.Join(root, e.src))
		if err != nil {
			return err
		}
		common = append(common, file{Name: e.name, Data: b})
	}

	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	blobs := map[string][]byte{}
	for _, arch := range archs {
		exe, err := build(root, version, arch)
		if err != nil {
			return err
		}
		name := fmt.Sprintf("regwatch-%s-windows-%s", version, arch)
		var buf bytes.Buffer
		files := append([]file{{Name: "regwatch.exe", Data: exe}}, common...)
		if err := writeZip(&buf, name, files, stamp); err != nil {
			return err
		}
		blobs[name+".zip"] = buf.Bytes()
	}
	for n, b := range blobs {
		if err := writeAtomic(filepath.Join(out, n), b); err != nil {
			return err
		}
	}
	sums := sha256Sums(blobs)
	if err := writeAtomic(filepath.Join(out, "SHA256SUMS"), []byte(sums)); err != nil {
		return err
	}
	// notes.md is the release body; it is not uploaded as an asset.
	if err := writeAtomic(filepath.Join(out, "notes.md"), []byte(notes)); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(out, "version.txt"), []byte(version+"\n")); err != nil {
		return err
	}
	fmt.Print(sums)
	return nil
}

// build cross-compiles regwatch.exe for one architecture and returns it.
func build(root, version, arch string) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "regwatch-release-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	exe := filepath.Join(tmp, "regwatch.exe")
	cmd := exec.Command("go", "build", "-trimpath",
		"-ldflags", "-s -w -X main.version="+version,
		"-o", exe, "./cmd/regwatch")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+arch, "CGO_ENABLED=0")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go build windows/%s: %w", arch, err)
	}
	return os.ReadFile(exe)
}

// writeAtomic writes under a temporary name and renames, so a reader never
// sees a half-written file.
func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
