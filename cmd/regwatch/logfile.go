// SPDX-License-Identifier: MIT

package main

import (
	"os"
)

// maxLog is the size at which the service log is rotated on start.
const maxLog = 10 << 20

// openLog opens the service log for appending. A log larger than maxLog is
// moved to <path>.1 first (one old file is kept).
func openLog(path string) (*os.File, error) {
	if st, err := os.Stat(path); err == nil && st.Size() > maxLog {
		_ = os.Remove(path + ".1")
		if err := os.Rename(path, path+".1"); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
}
