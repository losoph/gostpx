//go:build windows

package state

import (
	"sync"

	"golang.org/x/sys/windows"
)

// Lock acquires an exclusive inter-process lock on the state lock file using
// LockFileEx (blocking). The returned release function unlocks and closes the
// handle; it is safe to call more than once.
func Lock(statePath string) (func(), error) {
	p, err := windows.UTF16PtrFromString(statePath + ".lock")
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	var ol windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = windows.UnlockFileEx(h, 0, 1, 0, &ol)
			_ = windows.CloseHandle(h)
		})
	}, nil
}
