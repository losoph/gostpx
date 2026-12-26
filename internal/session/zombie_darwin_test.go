//go:build darwin

package session

import (
	"os/exec"
	"testing"
	"time"
)

// TestIsPIDAlive_FalseForUnreapedZombie pins the incident where a terminated
// CLI process stayed in zombie state (not yet reaped by its parent): kill(pid, 0)
// still succeeds, so off waited out its budget and reported a false failure.
func TestIsPIDAlive_FalseForUnreapedZombie(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start child: %v", err)
	}
	pid := cmd.Process.Pid
	defer func() { _ = cmd.Wait() }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !IsPIDAlive(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("IsPIDAlive(%d) is still true for an unreaped zombie", pid)
}

func TestIsPIDAlive_TrueForRunningChild(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start child: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	if !IsPIDAlive(cmd.Process.Pid) {
		t.Fatalf("IsPIDAlive(%d) = false for a running child", cmd.Process.Pid)
	}
}
