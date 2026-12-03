// SPDX-License-Identifier: MIT

//go:build !windows

package main

import "fmt"

// platformCommand handles commands that only exist on Windows.
func platformCommand(args []string) (bool, error) {
	if args[0] == "run" {
		return true, fmt.Errorf("%q needs Windows: the service watches process starts with ETW", args[0])
	}
	return false, nil
}
