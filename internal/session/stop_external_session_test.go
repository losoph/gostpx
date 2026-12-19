//go:build gostpxtest

package session

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/state"
	"github.com/losoph/gostpx/internal/sysproxy"
)

func TestStartRejectsExternalActiveSessionBeforeFallback(t *testing.T) {
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "state.json")
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = os.Getppid()
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}

	sess := New(filepath.Join(tmpDir, "config.toml"), statePath)
	if err := sess.Start(context.Background()); !errors.Is(err, ErrAlreadyActive) {
		t.Fatalf("Start() error = %v, want ErrAlreadyActive", err)
	}
}

func TestStopUsesStateListenersForDeadSession(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.toml")
	statePath := filepath.Join(tmpDir, "state.json")
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	cfg := config.DefaultConfig()
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = 99999999
	st.HTTPListen = "127.0.0.1:18081"
	st.SOCKSListen = "127.0.0.1:11081"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dryPath, []byte(`{"enabled":true,"http_host":"127.0.0.1","http_port":18081,"socks_host":"127.0.0.1","socks_port":11081}`), 0600); err != nil {
		t.Fatal(err)
	}

	sess := New(configPath, statePath)
	if err := sess.Stop("quit"); err != nil {
		t.Fatalf("Stop() returned error: %v", err)
	}
	data, err := os.ReadFile(dryPath)
	if err != nil {
		t.Fatal(err)
	}
	var dry sysproxy.Status
	if err := json.Unmarshal(data, &dry); err != nil {
		t.Fatal(err)
	}
	if dry.Enabled {
		t.Fatalf("dry sysproxy still enabled: %+v", dry)
	}
}

func TestStopDoesNotClearExternalActiveSession(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.toml")
	statePath := filepath.Join(tmpDir, "state.json")
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)

	const dryBefore = `{"enabled":true,"http_host":"127.0.0.1","http_port":18080,"socks_host":"127.0.0.1","socks_port":11080}`
	if err := os.WriteFile(dryPath, []byte(dryBefore), 0600); err != nil {
		t.Fatal(err)
	}

	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = os.Getppid()
	st.HTTPListen = "127.0.0.1:18080"
	st.SOCKSListen = "127.0.0.1:11080"
	if err := state.Save(statePath, st); err != nil {
		t.Fatal(err)
	}

	sess := New(configPath, statePath)
	if err := sess.Stop("quit"); err != nil {
		t.Fatalf("Stop() returned error: %v", err)
	}

	after, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ActiveSession || after.PID != st.PID {
		t.Fatalf("external session state was changed: %+v", after)
	}
	dryAfter, err := os.ReadFile(dryPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(dryAfter) != dryBefore {
		t.Fatalf("external session sysproxy was changed: %s", dryAfter)
	}
}
