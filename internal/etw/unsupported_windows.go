// SPDX-License-Identifier: MIT

//go:build windows && !(amd64 || arm64)

package etw

import (
	"context"
	"errors"
)

// DefaultSessionName is the name of the private real-time trace session.
const DefaultSessionName = "RegWatch Process Events"

// KernelProcess is only implemented for 64-bit Windows.
type KernelProcess struct {
	SessionName string
	Ready       func()
}

// Run implements Source.
func (KernelProcess) Run(context.Context, func(Event)) error {
	return errors.New("etw: only 64-bit Windows (amd64, arm64) is supported")
}

// DefaultRegistrySessionName is the name of the registry trace session.
const DefaultRegistrySessionName = "RegWatch Registry Events"

// KernelRegistry is only implemented for 64-bit Windows.
type KernelRegistry struct {
	SessionName string
	Ready       func()
	Stopped     func(RegistryStats)
}

// Run implements RegistrySource.
func (KernelRegistry) Run(context.Context, func(RegEvent)) error {
	return errors.New("etw: only 64-bit Windows (amd64, arm64) is supported")
}

// DefaultFileSessionName is the name of the folder trace session.
const DefaultFileSessionName = "RegWatch Folder Events"

// KernelFile is only implemented for 64-bit Windows.
type KernelFile struct {
	SessionName string
	Ready       func()
	Stopped     func(FileStats)
}

// Run implements FileSource.
func (KernelFile) Run(context.Context, func(DirCreated)) error {
	return errors.New("etw: only 64-bit Windows (amd64, arm64) is supported")
}

// LongPath returns p unchanged on this platform.
func LongPath(p string) string { return p }
