// SPDX-License-Identifier: MIT

//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "fakesetup: Windows only")
	os.Exit(2)
}
