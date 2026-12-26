//go:build !darwin && !windows

package session

func isZombieProcess(pid int) bool {
	return false
}
