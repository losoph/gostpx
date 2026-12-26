//go:build darwin

package session

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// processIdentity returns a stable identity of a running process (its start
// time), so a reused PID can be told apart from the original owner.
func processIdentity(pid int) (string, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil {
		if err == nil {
			err = errors.New("kern.proc.pid returned no process")
		}
		return "", err
	}
	if int(kp.Proc.P_pid) != pid {
		return "", fmt.Errorf("kern.proc.pid returned pid %d, want %d", kp.Proc.P_pid, pid)
	}
	ts := kp.Proc.P_starttime
	return fmt.Sprintf("%d.%06d", ts.Sec, ts.Usec), nil
}

const processIdentitySupported = true
