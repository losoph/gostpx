//go:build !darwin && !freebsd && !linux && !netbsd && !openbsd && !windows

package state

// Lock is a no-op on platforms without a supported advisory lock.
func Lock(statePath string) (func(), error) {
	return func() {}, nil
}
