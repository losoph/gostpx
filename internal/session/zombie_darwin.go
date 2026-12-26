//go:build darwin

package session

import "golang.org/x/sys/unix"

// darwinSZomb is SZOMB from sys/proc.h: process is awaiting collection by its parent.
const darwinSZomb = 5

// isZombieProcess reports whether pid is a zombie: kill(pid, 0) still succeeds
// for a zombie, so Signal(0) alone treats an exited-but-unreaped child as alive.
func isZombieProcess(pid int) bool {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil {
		return false
	}
	if int(kp.Proc.P_pid) != pid {
		return false
	}
	return kp.Proc.P_stat == darwinSZomb
}
