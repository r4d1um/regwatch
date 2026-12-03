// SPDX-License-Identifier: MIT

// Package proc suspends and resumes processes, so the first snapshot is taken
// before an installer can write to the registry.
package proc

// ResumeFunc resumes a suspended process. It is safe to call more than once.
type ResumeFunc func() error
