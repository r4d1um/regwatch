// SPDX-License-Identifier: MIT

//go:build windows

package etw

import "context"

// KernelProcess consumes Microsoft-Windows-Kernel-Process in a private
// real-time session (StartTrace/EnableTraceEx2/OpenTrace/ProcessTrace).
type KernelProcess struct{}

// Run implements Source.
func (KernelProcess) Run(context.Context, func(Event)) error { return ErrNotImplemented }
