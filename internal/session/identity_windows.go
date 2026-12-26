//go:build windows

package session

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// processIdentity returns a stable identity of a running process (its creation
// time), so a reused PID can be told apart from the original owner.
func processIdentity(pid int) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d.%d", creation.HighDateTime, creation.LowDateTime), nil
}

const processIdentitySupported = true
