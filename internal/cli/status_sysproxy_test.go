//go:build gostpxtest

package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/session"
	"github.com/losoph/gostpx/internal/state"
	"github.com/losoph/gostpx/internal/sysproxy"
)

type statusFixture struct {
	configPath string
	statePath  string
	dryPath    string
}

func newStatusFixture(t *testing.T, st *state.State, dry sysproxy.Status) *statusFixture {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", dir)
	dryPath := filepath.Join(dir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	configPath := filepath.Join(dir, "config.toml")
	statePath := filepath.Join(dir, "state.json")

	cfg := config.DefaultConfig()
	cfg.Proxy.Host = "127.0.0.1"
	cfg.Proxy.Port = 1080
	cfg.Sysproxy.HTTPListen = "127.0.0.1:18080"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:11080"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if st == nil {
		st = state.DefaultState()
	}
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(dry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dryPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	return &statusFixture{configPath: configPath, statePath: statePath, dryPath: dryPath}
}

func (f *statusFixture) dry(t *testing.T) sysproxy.Status {
	t.Helper()
	data, err := os.ReadFile(f.dryPath)
	if err != nil {
		t.Fatal(err)
	}
	var st sysproxy.Status
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func withStatusFlags(t *testing.T, asJSON bool) {
	t.Helper()
	prevJSON, prevIP := jsonOutput, checkIP
	jsonOutput, checkIP = asJSON, false
	t.Cleanup(func() { jsonOutput, checkIP = prevJSON, prevIP })
}

// TestStatus_InactiveSessionWithEnabledSysproxy is the incident lie: state says
// inactive, but the system proxy is enabled — status must not claim all traffic
// goes direct and must expose the real proxy state.
func TestStatus_InactiveSessionWithEnabledSysproxy(t *testing.T) {
	st := state.DefaultState()
	st.ActiveSession = false
	newStatusFixture(t, st, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18080,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11080, Service: "Wi-Fi",
	})

	withStatusFlags(t, false)
	text := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	if strings.Contains(text, "весь трафик идёт мимо прокси") {
		t.Fatalf("status claims all traffic is direct while sysproxy is enabled:\n%s", text)
	}
	if !strings.Contains(text, "18080") || !strings.Contains(text, "системный прокси") {
		t.Fatalf("status does not show the enabled system proxy:\n%s", text)
	}

	withStatusFlags(t, true)
	js := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	var got map[string]any
	if err := json.Unmarshal([]byte(js), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, js)
	}
	if got["state"] != "sysproxy_unmanaged" {
		t.Fatalf("state = %v, want sysproxy_unmanaged (json: %s)", got["state"], js)
	}
	if got["sysproxy_enabled"] != true {
		t.Fatalf("sysproxy_enabled = %v, want true", got["sysproxy_enabled"])
	}
	if got["sysproxy_addr"] != "127.0.0.1:18080" {
		t.Fatalf("sysproxy_addr = %v, want 127.0.0.1:18080", got["sysproxy_addr"])
	}
	if warningsContain(got, "all_traffic_direct") {
		t.Fatalf("warnings still claim all_traffic_direct: %v", got["warnings"])
	}
}

// TestStatus_ActiveSessionWithDisabledSysproxy warns that the session is alive
// while the system proxy is switched off in system settings.
func TestStatus_ActiveSessionWithDisabledSysproxy(t *testing.T) {
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = os.Getpid()
	st.HTTPListen = "127.0.0.1:18080"
	st.SOCKSListen = "127.0.0.1:11080"
	_ = newStatusFixture(t, st, sysproxy.Status{Enabled: false, Service: "Wi-Fi"})

	withStatusFlags(t, false)
	text := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	if !strings.Contains(text, "системный прокси выключен") {
		t.Fatalf("status does not warn about disabled system proxy:\n%s", text)
	}

	withStatusFlags(t, true)
	js := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	var got map[string]any
	if err := json.Unmarshal([]byte(js), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, js)
	}
	if got["state"] != "connected" {
		t.Fatalf("state = %v, want connected (json: %s)", got["state"], js)
	}
	if got["sysproxy_enabled"] != false {
		t.Fatalf("sysproxy_enabled = %v, want false", got["sysproxy_enabled"])
	}
	if !warningsContain(got, "sysproxy_disabled") {
		t.Fatalf("warnings lack sysproxy_disabled: %v", got["warnings"])
	}
}

// TestStatus_DeadSessionDoesNotModifySysproxy makes status read-only for the
// system proxy: recovering a dead PID must only repair state.json, keeping the
// listener addresses for explicit recovery.
func TestStatus_DeadSessionDoesNotModifySysproxy(t *testing.T) {
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 99999999
	st.HTTPListen = "127.0.0.1:18080"
	st.SOCKSListen = "127.0.0.1:11080"
	st.Reconnecting = true
	st.ReconnectAttempt = 4
	st.NextReconnect = time.Now().Add(30 * time.Second)
	st.NetworkDown = true
	f := newStatusFixture(t, st, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18080,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11080, Service: "Wi-Fi",
	})

	withStatusFlags(t, false)
	_ = captureStdout(func() { _ = runStatus(statusCmd, nil) })

	if dry := f.dry(t); !dry.Enabled || dry.HTTPPort != 18080 {
		t.Fatalf("status modified the system proxy: %+v", dry)
	}
	after, err := state.Load(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.ActiveSession || after.PID != 0 {
		t.Fatalf("dead session not cleared in state: %+v", after)
	}
	if after.Reconnecting || after.ReconnectAttempt != 0 || !after.NextReconnect.IsZero() || after.NetworkDown {
		t.Fatalf("stale reconnect metadata left in state: %+v", after)
	}
	// Listeners are kept: without them explicit recovery (RecoverDanglingProxy /
	// StopActiveSession) cannot match a stale enabled proxy on a fallback port.
	if after.HTTPListen != "127.0.0.1:18080" || after.SOCKSListen != "127.0.0.1:11080" {
		t.Fatalf("listeners lost for explicit recovery: http=%q socks=%q", after.HTTPListen, after.SOCKSListen)
	}
}

// TestStatus_ReconnectingWithEnabledSysproxy does not claim direct traffic when
// the system proxy is still enabled during reconnecting.
func TestStatus_ReconnectingWithEnabledSysproxy(t *testing.T) {
	st := state.DefaultState()
	st.ActiveSession = false
	st.PID = os.Getpid()
	st.Reconnecting = true
	st.ReconnectAttempt = 2
	st.NextReconnect = time.Now().Add(20 * time.Second)
	st.LastDisconnectReason = "upstream probe failed"
	_ = newStatusFixture(t, st, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18080, Service: "Wi-Fi",
	})

	withStatusFlags(t, false)
	text := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	if strings.Contains(text, "весь трафик идёт мимо прокси") {
		t.Fatalf("reconnecting status claims direct traffic while sysproxy is enabled:\n%s", text)
	}

	withStatusFlags(t, true)
	js := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	var got map[string]any
	if err := json.Unmarshal([]byte(js), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, js)
	}
	if got["state"] != "reconnecting" {
		t.Fatalf("state = %v, want reconnecting", got["state"])
	}
	if got["sysproxy_enabled"] != true {
		t.Fatalf("sysproxy_enabled = %v, want true", got["sysproxy_enabled"])
	}
	if warningsContain(got, "all_traffic_direct") {
		t.Fatalf("warnings still claim all_traffic_direct: %v", got["warnings"])
	}
}

func warningsContain(got map[string]any, want string) bool {
	raw, ok := got["warnings"].([]any)
	if !ok {
		return false
	}
	for _, w := range raw {
		if s, ok := w.(string); ok && s == want {
			return true
		}
	}
	return false
}

func TestStatus_ActiveSessionSysproxyMismatchJSON(t *testing.T) {
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = os.Getpid()
	st.HTTPListen = "127.0.0.1:18080"
	st.SOCKSListen = "127.0.0.1:11080"
	_ = newStatusFixture(t, st, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 19999, Service: "Wi-Fi",
	})

	withStatusFlags(t, false)
	text := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	if !strings.Contains(text, "19999") || !strings.Contains(text, "указывает на") {
		t.Fatalf("text status misses proxy mismatch:\n%s", text)
	}

	withStatusFlags(t, true)
	js := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	var got map[string]any
	if err := json.Unmarshal([]byte(js), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, js)
	}
	if !warningsContain(got, "sysproxy_mismatch") {
		t.Fatalf("warnings lack sysproxy_mismatch: %v", got["warnings"])
	}
}

// TestStatus_UnknownSysproxyOmitsField: when sysproxy.Current fails, JSON must
// not claim sysproxy_enabled=false (that would look like a verified disabled proxy).
func TestStatus_UnknownSysproxyOmitsField(t *testing.T) {
	st := state.DefaultState()
	dir := t.TempDir()
	t.Setenv("GOSTPX_CONFIG_DIR", dir)
	t.Setenv("GOSTPX_SYSPROXY_DRY", dir) // directory -> Current() fails

	cfg := config.DefaultConfig()
	if err := config.Save(filepath.Join(dir, "config.toml"), cfg); err != nil {
		t.Fatal(err)
	}
	if err := state.Save(filepath.Join(dir, "state.json"), st); err != nil {
		t.Fatal(err)
	}

	withStatusFlags(t, true)
	js := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	var got map[string]any
	if err := json.Unmarshal([]byte(js), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, js)
	}
	if _, present := got["sysproxy_enabled"]; present {
		t.Fatalf("unknown sysproxy state must omit sysproxy_enabled, got %v", got["sysproxy_enabled"])
	}
	if got["state"] == "sysproxy_unmanaged" {
		t.Fatalf("unknown sysproxy state must not claim sysproxy_unmanaged: %s", js)
	}
}

// TestStatus_RepairSerializesWithStateLock: status repair must take the same
// inter-process lock as Start/StopActiveSession so it cannot overwrite a new
// session that is being written concurrently.
func TestStatus_RepairSerializesWithStateLock(t *testing.T) {
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 99999998
	st.HTTPListen = "127.0.0.1:18080"
	st.SOCKSListen = "127.0.0.1:11080"
	f := newStatusFixture(t, st, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18080,
		SOCKSHost: "127.0.0.1", SOCKSPort: 11080, Service: "Wi-Fi",
	})

	withStatusFlags(t, false)
	unlock, err := state.Lock(f.statePath)
	if err != nil {
		t.Fatalf("state.Lock error: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_ = runStatus(statusCmd, nil)
		close(done)
	}()
	select {
	case <-done:
		unlock()
		t.Fatalf("runStatus repaired state while the state lock was held")
	case <-time.After(150 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runStatus did not complete after the state lock was released")
	}
	after, err := state.Load(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.ActiveSession || after.PID != 0 {
		t.Fatalf("dead session not repaired: %+v", after)
	}
}

// TestStatus_ReloadErrorDoesNotOverwriteState: if state.json cannot be re-read
// under the lock (e.g. corrupted concurrently), status must return an error and
// must not write back the previously loaded copy.
func TestStatus_ReloadErrorDoesNotOverwriteState(t *testing.T) {
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 99999995
	st.HTTPListen = "127.0.0.1:18080"
	st.SOCKSListen = "127.0.0.1:11080"
	f := newStatusFixture(t, st, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18080, Service: "Wi-Fi",
	})

	withStatusFlags(t, false)
	unlock, err := state.Lock(f.statePath)
	if err != nil {
		t.Fatalf("state.Lock error: %v", err)
	}
	errc := make(chan error, 1)
	go func() { errc <- runStatus(statusCmd, nil) }()
	time.Sleep(200 * time.Millisecond) // let it pass the initial load and block on the lock
	const corrupt = "{not valid json"
	if err := os.WriteFile(f.statePath, []byte(corrupt), 0600); err != nil {
		t.Fatal(err)
	}
	unlock()

	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("runStatus returned nil on reload error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runStatus did not finish after unlock")
	}
	data, err := os.ReadFile(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != corrupt {
		t.Fatalf("state.json was overwritten on reload error: %q", string(data))
	}
}

// TestStatus_PIDReusedUnrelatedIsDead: a record whose PID now belongs to an
// unrelated process (start-time identity mismatch) must be treated as dead,
// repaired, and never reported connected.
func TestStatus_PIDReusedUnrelatedIsDead(t *testing.T) {
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 424252
	st.PIDIdentity = "old-owner-start"
	st.HTTPListen = "127.0.0.1:18080"
	st.SOCKSListen = "127.0.0.1:11080"
	f := newStatusFixture(t, st, sysproxy.Status{
		Enabled: false, Service: "Wi-Fi",
	})

	restoreAlive := session.SetProcessHooksForTest(
		func(pid int) bool { return pid == 424252 },
		func(pid int) error { return nil },
	)
	defer restoreAlive()
	restoreID := session.SetProcessIdentityForTest(func(pid int) (string, error) {
		if pid == 424252 {
			return "unrelated-process-start", nil
		}
		return "", errors.New("unexpected pid")
	})
	defer restoreID()

	withStatusFlags(t, true)
	js := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	var got map[string]any
	if err := json.Unmarshal([]byte(js), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, js)
	}
	if got["state"] == "connected" {
		t.Fatalf("status reports connected for a reused PID: %s", js)
	}
	after, err := state.Load(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if after.ActiveSession || after.PID != 0 {
		t.Fatalf("reused-PID record not repaired: %+v", after)
	}
}

// TestStatus_UnknownIdentityDoesNotRepair: a transient identity read error must
// not be treated as a dead owner; state stays untouched.
func TestStatus_UnknownIdentityDoesNotRepair(t *testing.T) {
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 424254
	st.PIDIdentity = "owner-start"
	st.HTTPListen = "127.0.0.1:18080"
	st.SOCKSListen = "127.0.0.1:11080"
	f := newStatusFixture(t, st, sysproxy.Status{Enabled: false, Service: "Wi-Fi"})

	restoreAlive := session.SetProcessHooksForTest(
		func(pid int) bool { return pid == 424254 },
		func(pid int) error { return nil },
	)
	defer restoreAlive()
	restoreID := session.SetProcessIdentityForTest(func(pid int) (string, error) {
		return "", errors.New("identity read failed transiently")
	})
	defer restoreID()

	withStatusFlags(t, true)
	js := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	var got map[string]any
	if err := json.Unmarshal([]byte(js), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, js)
	}
	if got["state"] != "connected" {
		t.Fatalf("unknown identity should not mark session disconnected: %s", js)
	}
	after, err := state.Load(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ActiveSession || after.PID != 424254 || after.SessionID != st.SessionID {
		t.Fatalf("state repaired on unknown identity: %+v", after)
	}
}
