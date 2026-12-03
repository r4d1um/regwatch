// SPDX-License-Identifier: MIT

//go:build windows

package snapshot

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

const errorNoMoreItems = syscall.Errno(259) // ERROR_NO_MORE_ITEMS

// RegSaver saves keys with reg.exe ("reg save KEY FILE /y"). The service runs
// as LocalSystem, which holds the backup privilege reg save needs.
type RegSaver struct{}

// Save implements Saver.
func (RegSaver) Save(ctx context.Context, key, file string) error {
	cmd := exec.CommandContext(ctx, "reg.exe", "save", key, file, "/y")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// LoadedUsers lists the user SIDs whose hives are loaded under HKEY_USERS
// (logged-on users and services running with a profile).
func LoadedUsers() ([]string, error) {
	var k syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_USERS, nil, 0, syscall.KEY_ENUMERATE_SUB_KEYS, &k); err != nil {
		return nil, err
	}
	defer syscall.RegCloseKey(k)
	var out []string
	for i := uint32(0); ; i++ {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		err := syscall.RegEnumKeyEx(k, i, &buf[0], &n, nil, nil, nil, nil)
		if err == errorNoMoreItems {
			break
		}
		if err != nil {
			return out, err
		}
		sid := syscall.UTF16ToString(buf[:n])
		// Real accounts only: S-1-5-21-... (local and domain users).
		if strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasSuffix(strings.ToUpper(sid), "_CLASSES") {
			out = append(out, sid)
		}
	}
	return out, nil
}
