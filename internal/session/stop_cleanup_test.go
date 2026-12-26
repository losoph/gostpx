//go:build gostpxtest

package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/state"
	"github.com/losoph/gostpx/internal/sysproxy"
	"github.com/losoph/gostpx/internal/testupstream"
)

func testPIDIdentity(t *testing.T, identities map[int]string) {
	t.Helper()
	restore := SetProcessIdentityForTest(func(pid int) (string, error) {
		if id, ok := identities[pid]; ok {
			return id, nil
		}
		return "", fmt.Errorf("no test identity for pid %d", pid)
	})
	t.Cleanup(restore)
}

func testFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func writeDryProxy(t *testing.T, path string, st sysproxy.Status) {
	t.Helper()
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func readDryProxy(t *testing.T, path string) sysproxy.Status {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st sysproxy.Status
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestStopActiveSession_WaitsForSlowGracefulExit pins the incident where the
// owner process needs >750ms to unwind (networksetup over every service):
// off must wait for the real exit, not fail and leave stale state.
func TestStopActiveSession_WaitsForSlowGracefulExit(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}

	const fakePID = 424242
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = fakePID
	st.PIDIdentity = "id-424242"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	st.SysproxySnapshot = &sysproxy.Snapshot{Dry: &sysproxy.Status{Enabled: false}}
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	start := time.Now()
	exitAt := start.Add(900 * time.Millisecond)
	testPIDIdentity(t, map[int]string{fakePID: "id-424242"})
	restore := SetProcessHooksForTest(
		func(pid int) bool {
			if pid == fakePID {
				return time.Now().Before(exitAt)
			}
			return false
		},
		func(pid int) error { return nil },
	)
	defer restore()

	if err := StopActiveSession(statePath, "user disabled"); err != nil {
		t.Fatalf("StopActiveSession() error = %v (elapsed %v), want nil for a slow but graceful exit", err, time.Since(start))
	}
	if elapsed := time.Since(start); elapsed < 800*time.Millisecond {
		t.Fatalf("StopActiveSession returned in %v, waiting budget did not cover the slow exit", elapsed)
	}

	if dry := readDryProxy(t, dryPath); dry.Enabled {
		t.Fatalf("dry sysproxy still enabled after off: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.ActiveSession || after.PID != 0 {
		t.Fatalf("session not cleared: %+v", after)
	}
	if after.HTTPListen != "" || after.SOCKSListen != "" {
		t.Fatalf("stale listeners left in state: http=%q socks=%q", after.HTTPListen, after.SOCKSListen)
	}
}

// TestStopActiveSession_NewSessionTakingOverIsNotTouched pins the race where a
// new session starts on the same port after the old process exits: off must
// not unset its proxy and must not overwrite its state.
func TestStopActiveSession_NewSessionTakingOverIsNotTouched(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}

	const oldPID = 424242
	const newPID = 424243
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = oldPID
	st.PIDIdentity = "id-424242"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	exitAt := time.Now().Add(900 * time.Millisecond)
	testPIDIdentity(t, map[int]string{oldPID: "id-424242", newPID: "id-424243"})
	restore := SetProcessHooksForTest(
		func(pid int) bool {
			switch pid {
			case oldPID:
				return time.Now().Before(exitAt)
			case newPID:
				return true
			}
			return false
		},
		func(pid int) error { return nil },
	)
	defer restore()

	go func() {
		time.Sleep(200 * time.Millisecond)
		next := state.DefaultState()
		next.ActiveSession = true
		next.PID = newPID
		next.PIDIdentity = "id-424243"
		next.HTTPListen = "127.0.0.1:18081"
		next.SOCKSListen = "127.0.0.1:11081"
		_ = state.Save(statePath, next)
	}()

	if err := StopActiveSession(statePath, "user disabled"); err != nil {
		t.Fatalf("StopActiveSession() error = %v", err)
	}

	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ActiveSession || after.PID != newPID {
		t.Fatalf("new session state was clobbered: %+v", after)
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 18081 {
		t.Fatalf("new session proxy was unset: %+v", dry)
	}
}

func TestSessionStop_ClearsListenAddrsInState(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.toml")
	statePath := filepath.Join(tmpDir, "state.json")
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	upstream, err := testupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Proxy.Host = "127.0.0.1"
	cfg.Proxy.Port = upstream.Port()
	cfg.Sysproxy.HTTPListen = fmt.Sprintf("127.0.0.1:%d", testFreePort(t))
	cfg.Sysproxy.SOCKSListen = fmt.Sprintf("127.0.0.1:%d", testFreePort(t))
	cfg.Health.ProbeInterval = "10s"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := config.SavePassword(config.CredentialsPath(configPath), ""); err != nil {
		t.Fatal(err)
	}

	sess := New(configPath, statePath)
	if err := sess.Start(context.Background()); err != nil {
		t.Fatalf("Start() error: %v", err)
	}
	if err := sess.Stop("user disabled"); err != nil {
		t.Fatalf("Stop() error: %v", err)
	}

	st, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.ActiveSession || st.PID != 0 {
		t.Fatalf("session still marked active: %+v", st)
	}
	if st.HTTPListen != "" || st.SOCKSListen != "" {
		t.Fatalf("stale listeners left in state after Stop: http=%q socks=%q", st.HTTPListen, st.SOCKSListen)
	}
}

// TestFreshStart_SanitizesStaleOwnProxySnapshot pins the poisoned snapshot:
// a stale system proxy pointing at our own listener ports must not be captured
// as the pre-session original (otherwise Stop restores a self-proxy).
func TestFreshStart_SanitizesStaleOwnProxySnapshot(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.toml")
	statePath := filepath.Join(tmpDir, "state.json")
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	upstream, err := testupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	httpPort := testFreePort(t)
	socksPort := testFreePort(t)
	cfg := config.DefaultConfig()
	cfg.Proxy.Host = "127.0.0.1"
	cfg.Proxy.Port = upstream.Port()
	cfg.Sysproxy.HTTPListen = fmt.Sprintf("127.0.0.1:%d", httpPort)
	cfg.Sysproxy.SOCKSListen = fmt.Sprintf("127.0.0.1:%d", socksPort)
	cfg.Health.ProbeInterval = "10s"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := config.SavePassword(config.CredentialsPath(configPath), ""); err != nil {
		t.Fatal(err)
	}

	// Stale self-proxy from a previous crashed run already points at our ports.
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: httpPort,
		SOCKSHost: "127.0.0.1", SOCKSPort: socksPort, Service: "Wi-Fi",
	})

	sess := New(configPath, statePath)
	if err := sess.Start(context.Background()); err != nil {
		t.Fatalf("Start() error: %v", err)
	}
	if err := sess.Stop("user disabled"); err != nil {
		t.Fatalf("Stop() error: %v", err)
	}

	dry := readDryProxy(t, dryPath)
	if dry.Enabled {
		t.Fatalf("Stop restored a self-proxy snapshot: %+v", dry)
	}
	if dry.HTTPPort == httpPort || dry.SOCKSPort == socksPort {
		t.Fatalf("dry proxy still points at our listeners: %+v", dry)
	}
}

func TestStopActiveSession_TimeoutLeavesProxyAndStateUntouched(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}

	const stuckPID = 424244
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = stuckPID
	st.PIDIdentity = "id-424244"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	prevTimeout, prevPoll := stopWaitTimeout, stopPollInterval
	stopWaitTimeout, stopPollInterval = 150*time.Millisecond, 20*time.Millisecond
	defer func() { stopWaitTimeout, stopPollInterval = prevTimeout, prevPoll }()

	testPIDIdentity(t, map[int]string{stuckPID: "id-424244"})
	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == stuckPID },
		func(pid int) error { return nil },
	)
	defer restore()

	if err := StopActiveSession(statePath, "user disabled"); err == nil {
		t.Fatalf("StopActiveSession() = nil, want timeout error")
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 18081 {
		t.Fatalf("proxy was touched on timeout: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ActiveSession || after.PID != stuckPID || after.HTTPListen != "127.0.0.1:18081" {
		t.Fatalf("state was touched on timeout: %+v", after)
	}
}

// TestStopActiveSession_ReusedPIDOwnerIsNotTouched covers PID reuse: the old
// host record has no session_id and its PID is dead, but the same PID now
// belongs to a live new owner. After reload, any live owner in state means stop
// must not unset its proxy or overwrite its state.
func TestStopActiveSession_ReusedPIDOwnerIsNotTouched(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}

	const reusedPID = 424245
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = reusedPID
	st.PIDIdentity = "id-424245"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	// First liveness check (targetPID) reports dead, so stop skips waiting;
	// after reload the same PID is reported alive (reused by a new process).
	checks := 0
	testPIDIdentity(t, map[int]string{reusedPID: "id-424245"})
	restore := SetProcessHooksForTest(
		func(pid int) bool {
			if pid != reusedPID {
				return false
			}
			checks++
			return checks > 1
		},
		func(pid int) error { return nil },
	)
	defer restore()

	if err := StopActiveSession(statePath, "user disabled"); err != nil {
		t.Fatalf("StopActiveSession() error = %v", err)
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 18081 {
		t.Fatalf("proxy of reused-PID owner was unset: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ActiveSession || after.PID != reusedPID {
		t.Fatalf("state of reused-PID owner was clobbered: %+v", after)
	}
}

// TestSessionStop_UnsetFailureKeepsSnapshotAndListeners: a failed cleanup must
// not erase the snapshot and bound addresses needed by a later explicit recovery.
func TestSessionStop_UnsetFailureKeepsSnapshotAndListeners(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	t.Setenv("GOSTPX_SYSPROXY_DRY", tmpDir) // directory -> sysproxy.Unset fails

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18080"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11080"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 99999997
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	st.SysproxySnapshot = &sysproxy.Snapshot{Dry: &sysproxy.Status{Enabled: false}}
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}

	sess := New(configPath, statePath)
	if err := sess.Stop("user disabled"); err == nil {
		// Stop records the cleanup error; ensure it does not silently succeed.
		t.Fatal("Stop() = nil, want unset error")
	}

	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.SysproxySnapshot == nil {
		t.Fatalf("snapshot dropped after failed unset: %+v", after)
	}
	if after.HTTPListen != "127.0.0.1:18081" || after.SOCKSListen != "127.0.0.1:11081" {
		t.Fatalf("bound listeners lost after failed unset: http=%q socks=%q", after.HTTPListen, after.SOCKSListen)
	}
}

// TestStopActiveSession_SerializesWithStateLock: stop takes the same
// inter-process state lock as Start, so it waits for an in-flight owner change
// instead of racing with it.
func TestStopActiveSession_SerializesWithStateLock(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 99999996 // dead
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}

	unlock, err := state.Lock(statePath)
	if err != nil {
		t.Fatalf("state.Lock error: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- StopActiveSession(statePath, "user disabled") }()

	select {
	case err := <-done:
		unlock()
		t.Fatalf("StopActiveSession finished while the state lock was held: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	unlock()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("StopActiveSession after unlock error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("StopActiveSession did not proceed after the state lock was released")
	}
}

// TestStopActiveSession_InactiveStaleLivePIDIsNotAnOwner: an inactive record
// keeping a live unrelated PID (PID reuse) must not block cleanup and must not
// be treated as a session process.
func TestStopActiveSession_InactiveStaleLivePIDIsNotAnOwner(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}

	livePID := os.Getppid()
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = false
	st.PID = livePID
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	st.SysproxySnapshot = &sysproxy.Snapshot{Dry: &sysproxy.Status{Enabled: false}}
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	prevTimeout, prevPoll := stopWaitTimeout, stopPollInterval
	stopWaitTimeout, stopPollInterval = 100*time.Millisecond, 10*time.Millisecond
	defer func() { stopWaitTimeout, stopPollInterval = prevTimeout, prevPoll }()

	terminated := false
	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == livePID },
		func(pid int) error { terminated = true; return nil },
	)
	defer restore()

	if err := StopActiveSession(statePath, "user disabled"); err != nil {
		t.Fatalf("StopActiveSession() error = %v", err)
	}
	if terminated {
		t.Fatal("StopActiveSession tried to terminate an inactive record's stale PID")
	}
	if dry := readDryProxy(t, dryPath); dry.Enabled {
		t.Fatalf("stale proxy not cleaned for inactive record: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.ActiveSession || after.PID != 0 {
		t.Fatalf("inactive record not cleaned: %+v", after)
	}
}

// TestStopActiveSession_SelfOwnedSessionIsNotTouched: calling StopActiveSession
// from the process that owns the live session must not unset its own proxy or
// clear its own state (in-process callers use Session.Stop).
func TestStopActiveSession_SelfOwnedSessionIsNotTouched(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = os.Getpid()
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	st.SysproxySnapshot = &sysproxy.Snapshot{Dry: &sysproxy.Status{Enabled: false}}
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	if err := StopActiveSession(statePath, "user disabled"); err != nil {
		t.Fatalf("StopActiveSession() error = %v", err)
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 18081 {
		t.Fatalf("self-owned proxy was unset: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ActiveSession || after.PID != os.Getpid() {
		t.Fatalf("self-owned state was clobbered: %+v", after)
	}
}

// TestStopActiveSession_ReconnectingOwnerIsOwned: a reconnecting owner has
// ActiveSession=false but Reconnecting=true; off must still terminate/wait for
// it instead of skipping ownership and racing with its loop.
func TestStopActiveSession_ReconnectingOwnerIsOwned(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	const reconnPID = 424246
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = false
	st.Reconnecting = true
	st.ReconnectAttempt = 2
	st.PID = reconnPID
	st.PIDIdentity = "id-424246"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	exitAt := time.Now().Add(150 * time.Millisecond)
	terminated := false
	testPIDIdentity(t, map[int]string{reconnPID: "id-424246"})
	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == reconnPID && time.Now().Before(exitAt) },
		func(pid int) error { terminated = true; return nil },
	)
	defer restore()

	if err := StopActiveSession(statePath, "user disabled"); err != nil {
		t.Fatalf("StopActiveSession() error = %v", err)
	}
	if !terminated {
		t.Fatal("reconnecting owner was not terminated by off")
	}
	if dry := readDryProxy(t, dryPath); dry.Enabled {
		t.Fatalf("proxy stayed enabled after stopping reconnecting owner: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.ActiveSession || after.Reconnecting || after.PID != 0 {
		t.Fatalf("reconnecting owner state not cleared: %+v", after)
	}
}

// TestStopActiveSession_PIDReusedByUnrelatedProcessCleansStaleRecord: when the
// recorded PID is now used by an unrelated process (start-time identity
// mismatch), off must not signal it and must clean the stale record.
func TestStopActiveSession_PIDReusedByUnrelatedProcessCleansStaleRecord(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	const reusedPID = 424249
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = reusedPID
	st.PIDIdentity = "old-owner-identity"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	terminated := false
	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == reusedPID },
		func(pid int) error { terminated = true; return nil },
	)
	defer restore()
	testPIDIdentity(t, map[int]string{reusedPID: "unrelated-process-identity"})

	if err := StopActiveSession(statePath, "user disabled"); err != nil {
		t.Fatalf("StopActiveSession() error = %v", err)
	}
	if terminated {
		t.Fatal("StopActiveSession signalled an unrelated process with a reused PID")
	}
	if dry := readDryProxy(t, dryPath); dry.Enabled {
		t.Fatalf("stale proxy was not cleaned: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.ActiveSession || after.PID != 0 {
		t.Fatalf("stale record was not cleared: %+v", after)
	}
}

// TestStopActiveSession_LegacyLiveRecordWithoutIdentityRefuses: a legacy record
// with a live PID and no pid_identity is ambiguous; off must fail closed with
// an explicit error and leave both the process and proxy/state untouched.
func TestStopActiveSession_LegacyLiveRecordWithoutIdentityRefuses(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	const legacyPID = 424250
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = legacyPID
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	terminated := false
	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == legacyPID },
		func(pid int) error { terminated = true; return nil },
	)
	defer restore()

	err := StopActiveSession(statePath, "user disabled")
	if err == nil {
		t.Fatal("StopActiveSession() = nil for ambiguous legacy record, want error")
	}
	if !strings.Contains(err.Error(), "pid_identity") {
		t.Fatalf("error should mention pid_identity, got: %v", err)
	}
	if terminated {
		t.Fatal("StopActiveSession signalled an unverified PID")
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 18081 {
		t.Fatalf("proxy was touched for ambiguous legacy record: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ActiveSession || after.PID != legacyPID {
		t.Fatalf("state was modified for ambiguous legacy record: %+v", after)
	}
}

// TestStopActiveSession_ChangedInactiveRecordAbortsCleanup: if the state record
// was replaced by another (inactive) record while off was waiting for the lock,
// off must not unset anything.
func TestStopActiveSession_ChangedInactiveRecordAbortsCleanup(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 99999994 // dead
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	unlock, err := state.Lock(statePath)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- StopActiveSession(statePath, "user disabled") }()
	time.Sleep(150 * time.Millisecond)

	// Another session recorded an inactive state (e.g. finished its own stop).
	other := state.DefaultState()
	other.ActiveSession = false
	other.SessionID = "another-session"
	other.LastDisconnectReason = "other"
	if err := state.Save(statePath, other); err != nil {
		t.Fatal(err)
	}
	unlock()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("StopActiveSession() = nil for a changed record, want explicit error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("StopActiveSession did not finish")
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 18081 {
		t.Fatalf("proxy of a changed record was unset: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.SessionID != "another-session" || after.ActiveSession {
		t.Fatalf("changed record was overwritten: %+v", after)
	}
}

// TestStopActiveSession_ChangedRecordSamePIDEmptyIDsAbortsCleanup: a replaced
// record may have the same PID and empty identifiers; any field change
// (ownership flag, addresses, snapshot) means the record is not ours.
func TestStopActiveSession_ChangedRecordSamePIDEmptyIDsAbortsCleanup(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 99999993 // dead
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	unlock, err := state.Lock(statePath)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- StopActiveSession(statePath, "user disabled") }()
	time.Sleep(150 * time.Millisecond)

	// Same PID, empty session_id/pid_identity, but ownership flag changed.
	replaced := state.DefaultState()
	replaced.ActiveSession = false
	replaced.PID = 99999993
	replaced.HTTPListen = "127.0.0.1:18081"
	replaced.SOCKSListen = "127.0.0.1:11081"
	replaced.LastDisconnectReason = "replaced"
	if err := state.Save(statePath, replaced); err != nil {
		t.Fatal(err)
	}
	unlock()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("StopActiveSession() = nil for a replaced record, want explicit error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("StopActiveSession did not finish")
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 18081 {
		t.Fatalf("proxy of replaced record was unset: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.LastDisconnectReason != "replaced" || after.ActiveSession {
		t.Fatalf("replaced record was overwritten: %+v", after)
	}
}

// TestStopActiveSession_WaitStopsWhenPIDReused: if the recorded PID is reused
// by another process while off is waiting after SIGTERM, the wait must stop and
// re-evaluate ownership instead of timing out.
func TestStopActiveSession_WaitStopsWhenPIDReused(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	const reusedPID = 424251
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = reusedPID
	st.PIDIdentity = "id-owner-424251"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == reusedPID },
		func(pid int) error { return nil },
	)
	defer restore()
	idCalls := 0
	restoreID := SetProcessIdentityForTest(func(pid int) (string, error) {
		if pid != reusedPID {
			return "", fmt.Errorf("unexpected pid %d", pid)
		}
		idCalls++
		if idCalls == 1 {
			return "id-owner-424251", nil
		}
		return "id-unrelated-process", nil
	})
	defer restoreID()

	start := time.Now()
	err := StopActiveSession(statePath, "user disabled")
	if err == nil {
		t.Fatalf("StopActiveSession() = nil on PID reuse during wait, want fail-closed error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("wait did not stop on PID reuse: elapsed %v", elapsed)
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 18081 {
		t.Fatalf("proxy was touched when PID was reused during wait: %+v", dry)
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ActiveSession || after.PID != reusedPID {
		t.Fatalf("state was modified when PID was reused during wait: %+v", after)
	}

	// A retry sees the identity mismatch from the start (no wait) and cleans
	// the stale record safely.
	if err := StopActiveSession(statePath, "user disabled"); err != nil {
		t.Fatalf("retry StopActiveSession() error = %v", err)
	}
	if dry := readDryProxy(t, dryPath); dry.Enabled {
		t.Fatalf("stale record proxy not cleaned on retry: %+v", dry)
	}
	if after, err = state.Load(statePath); err != nil {
		t.Fatal(err)
	} else if after.ActiveSession || after.PID != 0 {
		t.Fatalf("stale record not cleared on retry: %+v", after)
	}
}

// TestStart_IdentityFailureDoesNotStartEngine: identity/session-id generation
// happens before the engine is created; failure aborts with no active state and
// no leaked listener.
func TestStart_IdentityFailureDoesNotStartEngine(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.toml")
	statePath := filepath.Join(tmpDir, "state.json")
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	httpPort := testFreePort(t)
	socksPort := testFreePort(t)
	cfg := config.DefaultConfig()
	cfg.Proxy.Host = "127.0.0.1"
	cfg.Proxy.Port = 1
	cfg.Sysproxy.HTTPListen = fmt.Sprintf("127.0.0.1:%d", httpPort)
	cfg.Sysproxy.SOCKSListen = fmt.Sprintf("127.0.0.1:%d", socksPort)
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := config.SavePassword(config.CredentialsPath(configPath), ""); err != nil {
		t.Fatal(err)
	}

	restoreID := SetProcessIdentityForTest(func(pid int) (string, error) {
		return "", fmt.Errorf("identity unavailable in test")
	})
	defer restoreID()

	sess := New(configPath, statePath)
	if err := sess.Start(context.Background()); err == nil {
		t.Fatal("Start() = nil, want identity error")
	}
	if sess.IsActive() {
		t.Fatal("session is active after identity failure")
	}
	st, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.ActiveSession || st.PID != 0 {
		t.Fatalf("state modified after identity failure: %+v", st)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort))
	if err != nil {
		t.Fatalf("listener leaked after identity failure: %v", err)
	}
	_ = ln.Close()
}

// TestRecoverDanglingProxy_IgnoresReusedPIDOwner: an active record whose PID is
// now used by an unrelated process must be treated as a dangling proxy and
// recovered (identity mismatch = owner gone).
func TestRecoverDanglingProxy_IgnoresReusedPIDOwner(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Proxy.Host = "127.0.0.1"
	cfg.Proxy.Port = 1
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	const reusedPID = 424253
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = reusedPID
	st.PIDIdentity = "old-owner-start"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	st.SysproxySnapshot = &sysproxy.Snapshot{Dry: &sysproxy.Status{Enabled: false}}
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == reusedPID },
		func(pid int) error { return nil },
	)
	defer restore()
	testPIDIdentity(t, map[int]string{reusedPID: "unrelated-process-start"})

	res, err := RecoverDanglingProxy(configPath, statePath)
	if err != nil {
		t.Fatalf("RecoverDanglingProxy() error = %v", err)
	}
	if !res.Recovered {
		t.Fatalf("expected dangling proxy to be recovered on PID identity mismatch, got %+v", res)
	}
	if dry := readDryProxy(t, dryPath); dry.Enabled {
		t.Fatalf("dangling proxy not unset: %+v", dry)
	}
}

// TestStart_SecondSameProcessSessionRejected: an active record owned by this
// very process (another Session instance) must be rejected as already active,
// so a second Start cannot overwrite the original snapshot.
func TestStart_SecondSameProcessSessionRejected(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.toml")
	statePath := filepath.Join(tmpDir, "state.json")
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	upstream, err := testupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Proxy.Host = "127.0.0.1"
	cfg.Proxy.Port = upstream.Port()
	cfg.Sysproxy.HTTPListen = fmt.Sprintf("127.0.0.1:%d", testFreePort(t))
	cfg.Sysproxy.SOCKSListen = fmt.Sprintf("127.0.0.1:%d", testFreePort(t))
	cfg.Health.ProbeInterval = "10s"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := config.SavePassword(config.CredentialsPath(configPath), ""); err != nil {
		t.Fatal(err)
	}

	first := New(configPath, statePath)
	if err := first.Start(context.Background()); err != nil {
		t.Fatalf("first Start() error: %v", err)
	}
	defer func() { _ = first.Stop("quit") }()

	before, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if before.SysproxySnapshot == nil {
		t.Fatal("expected snapshot after first Start")
	}

	second := New(configPath, statePath)
	err = second.Start(context.Background())
	if !errors.Is(err, ErrAlreadyActive) {
		t.Fatalf("second Start() error = %v, want ErrAlreadyActive", err)
	}
	if second.IsActive() {
		t.Fatal("second session became active")
	}
	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.PID != before.PID || after.SessionID != before.SessionID || after.HTTPListen != before.HTTPListen {
		t.Fatalf("active record overwritten by second Start: before=%+v after=%+v", before, after)
	}
	if after.SysproxySnapshot == nil {
		t.Fatalf("original snapshot lost after rejected second Start: %+v", after)
	}
}

// TestRecoverDanglingProxy_UnknownIdentitySkipsRecovery: a transient identity
// read error must not be treated as a dead owner (proxy and state untouched).
func TestRecoverDanglingProxy_UnknownIdentitySkipsRecovery(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	cfg.Proxy.Host = "127.0.0.1"
	cfg.Proxy.Port = 1
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18081"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11081"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	const pid = 424255
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = pid
	st.PIDIdentity = "owner-start"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11081, Service: "Wi-Fi",
	})

	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == 424255 },
		func(pid int) error { return nil },
	)
	defer restore()
	restoreID := SetProcessIdentityForTest(func(pid int) (string, error) {
		return "", fmt.Errorf("identity read failed transiently")
	})
	defer restoreID()

	res, err := RecoverDanglingProxy(configPath, statePath)
	if err != nil {
		t.Fatalf("RecoverDanglingProxy() error = %v", err)
	}
	if res.Recovered {
		t.Fatalf("proxy recovered on unknown identity: %+v", res)
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled {
		t.Fatalf("proxy unset on unknown identity: %+v", dry)
	}
}
