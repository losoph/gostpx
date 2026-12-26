//go:build darwin || freebsd || linux || netbsd || openbsd

package state

import (
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// Lock acquires an exclusive inter-process advisory lock associated with the
// state file. It blocks until the lock is available. The returned release
// function unlocks and closes the lock file; it is safe to call more than once.
func Lock(statePath string) (func(), error) {
	f, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
			_ = f.Close()
		})
	}, nil
}
