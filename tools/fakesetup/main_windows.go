// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	advapi32           = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKeyEx = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValueEx  = advapi32.NewProc("RegSetValueExW")
	procRegDeleteValue = advapi32.NewProc("RegDeleteValueW")
)

const (
	keyAllAccess   = 0xF003F
	keyWow64_64Key = 0x0100
	regSZ          = 1
	regDWORD       = 4
	regMultiSZ     = 7
)

func main() {
	// Give the watcher time to suspend us and take the first snapshot
	// before anything is written (ETW delivers start events with a delay).
	time.Sleep(3 * time.Second)
	if err := install(); err != nil {
		fmt.Fprintln(os.Stderr, "fakesetup:", err)
		os.Exit(1)
	}
	fmt.Println("fakesetup: done")
}

func install() error {
	widget, err := create(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\RegWatchE2E\Contoso Widget`)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(widget)
	if err := setString(widget, "DisplayName", regSZ, "Contoso Widget"); err != nil {
		return err
	}
	if err := setString(widget, "Version", regSZ, "1.2.3"); err != nil {
		return err
	}
	if err := setDWORD(widget, "InstallCount", 7); err != nil {
		return err
	}
	if err := setString(widget, "Paths", regMultiSZ, `C:\Contoso\bin`, `C:\Contoso\lib`); err != nil {
		return err
	}

	existing, err := create(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\RegWatchE2E\Existing`)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(existing)
	if err := setString(existing, "Mode", regSZ, "new"); err != nil {
		return err
	}
	if err := deleteValue(existing, "Obsolete"); err != nil {
		return err
	}

	settings, err := create(syscall.HKEY_CURRENT_USER, `Software\RegWatchE2E\Settings`)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(settings)
	if err := setString(settings, "Theme", regSZ, "dark"); err != nil {
		return err
	}

	// A child process: it must join the session.
	out, err := exec.Command("reg.exe", "add", `HKLM\SOFTWARE\RegWatchE2E\Child`, "/v", "FromChild", "/d", "yes", "/f").CombinedOutput()
	if err != nil {
		return fmt.Errorf("reg add: %w: %s", err, out)
	}
	if root := os.Getenv("REGWATCH_E2E_FOLDERS"); root != "" {
		return folders(root)
	}
	return nil
}

func folders(root string) error {
	files := map[string]int{`Contoso Widget\widget.dll`: 1000, `Contoso Widget\docs\readme.txt`: 10}
	for name, size := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(filepath.Join(root, "Doomed")); err != nil {
		return err
	}
	out, err := exec.Command("cmd.exe", "/c", "mkdir", filepath.Join(root, "FromChild")).CombinedOutput()
	if err != nil {
		return fmt.Errorf("mkdir: %w: %s", err, out)
	}
	return nil
}

func create(root syscall.Handle, path string) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	var disp uint32
	r, _, _ := procRegCreateKeyEx.Call(uintptr(root), uintptr(unsafe.Pointer(p)), 0, 0, 0,
		keyAllAccess|keyWow64_64Key, 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disp)))
	if r != 0 {
		return 0, fmt.Errorf("create %s: %w", path, syscall.Errno(r))
	}
	return h, nil
}

func set(k syscall.Handle, name string, typ uint32, data []byte) error {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var p *byte
	if len(data) > 0 {
		p = &data[0]
	}
	r, _, _ := procRegSetValueEx.Call(uintptr(k), uintptr(unsafe.Pointer(n)), 0, uintptr(typ),
		uintptr(unsafe.Pointer(p)), uintptr(len(data)))
	if r != 0 {
		return fmt.Errorf("set %s: %w", name, syscall.Errno(r))
	}
	return nil
}

// setString writes REG_SZ (one string) or REG_MULTI_SZ (several).
func setString(k syscall.Handle, name string, typ uint32, s ...string) error {
	var u []uint16
	for _, x := range s {
		u = append(u, utf16.Encode([]rune(x))...)
		u = append(u, 0)
	}
	if typ == regMultiSZ {
		u = append(u, 0)
	}
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[i*2], b[i*2+1] = byte(c), byte(c>>8)
	}
	return set(k, name, typ, b)
}

func setDWORD(k syscall.Handle, name string, v uint32) error {
	return set(k, name, regDWORD, []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
}

func deleteValue(k syscall.Handle, name string) error {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	if r, _, _ := procRegDeleteValue.Call(uintptr(k), uintptr(unsafe.Pointer(n))); r != 0 {
		return fmt.Errorf("delete %s: %w", name, syscall.Errno(r))
	}
	return nil
}
