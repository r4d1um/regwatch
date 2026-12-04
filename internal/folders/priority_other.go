// SPDX-License-Identifier: MIT

//go:build !windows

package folders

// backgroundIO is a no-op outside Windows.
func backgroundIO() (restore func()) { return func() {} }
