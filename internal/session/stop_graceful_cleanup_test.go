//go:build gostpxtest

package session

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/state"
	"github.com/losoph/gostpx/internal/sysproxy"
)

// TestStopActiveSession_SignalledOwnerGracefulCleanupSucceeds pins the
// GUI/CLI overlap bug where `gostpx off` signalled a verified owner, the owner
// ran Session.Stop() cleanly (unsetting sysproxy and writing PID=0), and off
// falsely reported "запись состояния изменена другим процессом (PID 0)".
func TestStopActiveSession_SignalledOwnerGracefulCleanupSucceeds(t *testing.T) {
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

	const ownerPID = 424260
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = ownerPID
	st.PIDIdentity = "id-424260"
	st.SessionID = "sess-424260"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	st.SysproxySnapshot = &sysproxy.Snapshot{Dry: &sysproxy.Status{Enabled: false}}
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	// Record an unrelated enabled dry proxy so we can prove off did not call Unset.
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 19999, Service: "Wi-Fi",
	})

	alive := true
	testPIDIdentity(t, map[int]string{ownerPID: "id-424260"})
	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == ownerPID && alive },
		func(pid int) error {
			// Simulate the owner catching SIGTERM, unsetting its own proxy,
			// and writing a clean inactive state.json with PID 0.
			cleaned := state.DefaultState()
			cleaned.ActiveSession = false
			cleaned.PID = 0
			cleaned.PIDIdentity = ""
			cleaned.SessionID = ""
			cleaned.HTTPListen = ""
			cleaned.SOCKSListen = ""
			cleaned.SysproxySnapshot = nil
			cleaned.LastDisconnectReason = "stopped"
			cleaned.Reconnecting = false
			cleaned.NetworkDown = false
			cleaned.ReconnectAttempt = 0
			cleaned.NextReconnect = time.Time{}
			_ = state.Save(statePath, cleaned)
			alive = false
			return nil
		},
	)
	defer restore()

	if err := StopActiveSession(statePath, "user disabled"); err != nil {
		t.Fatalf("StopActiveSession() error = %v, want nil after owner's graceful cleanup", err)
	}

	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.LastDisconnectReason != "stopped" {
		t.Fatalf("owner's disconnect reason overwritten: got %q, want %q", after.LastDisconnectReason, "stopped")
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 19999 {
		t.Fatalf("off should not touch sysproxy after owner cleaned up: %+v", dry)
	}
}

// TestStopActiveSession_SignalledOwnerLeavingSnapshotStillFailsClosed ensures
// that if the signalled owner failed to unset its proxy (leaving snapshot or
// listener addresses behind), off still reports an error instead of returning nil.
func TestStopActiveSession_SignalledOwnerLeavingSnapshotStillFailsClosed(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", tmpDir)
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(tmpDir, "config.toml")
	cfg := config.DefaultConfig()
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}

	const ownerPID = 424261
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = ownerPID
	st.PIDIdentity = "id-424261"
	st.SessionID = "sess-424261"
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	st.SysproxySnapshot = &sysproxy.Snapshot{Dry: &sysproxy.Status{Enabled: false}}
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	writeDryProxy(t, dryPath, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18081, Service: "Wi-Fi",
	})

	alive := true
	testPIDIdentity(t, map[int]string{ownerPID: "id-424261"})
	restore := SetProcessHooksForTest(
		func(pid int) bool { return pid == ownerPID && alive },
		func(pid int) error {
			// Simulate owner failing Unset: PID cleared, snapshot/listeners kept.
			partial := state.DefaultState()
			partial.ActiveSession = false
			partial.PID = 0
			partial.HTTPListen = "127.0.0.1:18081"
			partial.SOCKSListen = "127.0.0.1:11081"
			partial.SysproxySnapshot = &sysproxy.Snapshot{Dry: &sysproxy.Status{Enabled: false}}
			partial.LastDisconnectReason = "stopped (ошибка снятия прокси)"
			_ = state.Save(statePath, partial)
			alive = false
			return nil
		},
	)
	defer restore()

	err := StopActiveSession(statePath, "user disabled")
	if err == nil {
		t.Fatal("StopActiveSession() = nil when owner left snapshot/listeners behind, want error")
	}
	if !strings.Contains(err.Error(), "изменена другим процессом") {
		t.Fatalf("unexpected error: %v", err)
	}
	if dry := readDryProxy(t, dryPath); !dry.Enabled || dry.HTTPPort != 18081 {
		t.Fatalf("proxy was modified despite partial record: %+v", dry)
	}
}
