// SPDX-License-Identifier: MIT

//go:build !windows

package proc

import "errors"

// Suspend is only available on Windows.
func Suspend(uint32) (ResumeFunc, error) {
	return nil, errors.New("suspending processes needs Windows")
}
