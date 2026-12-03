// SPDX-License-Identifier: MIT

//go:build !windows

package main

import "fmt"

// platformCommand handles commands that only exist on Windows.
func platformCommand(args []string) (bool, error) {
	switch args[0] {
	case "run", "service":
		return true, fmt.Errorf("%q needs Windows: it watches process starts with ETW", args[0])
	}
	return false, nil
}
