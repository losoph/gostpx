//go:build !darwin && !windows

package session

import "errors"

func processIdentity(pid int) (string, error) {
	return "", errors.New("process identity is not supported on this OS")
}

// processIdentitySupported is false here: callers fall back to PID-only mode.
const processIdentitySupported = false
