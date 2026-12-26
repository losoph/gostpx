//go:build gostpxtest

package session

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/engine"
	"github.com/losoph/gostpx/internal/state"
	"github.com/losoph/gostpx/internal/testupstream"
)

// TestReconnectLoop_KicksOnNetworkEvent: a network hint must interrupt the
// long backoff timer and probe upstream immediately instead of waiting 30s.
func TestReconnectLoop_KicksOnNetworkEvent(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.toml")
	statePath := filepath.Join(tmpDir, "state.json")
	dryFile := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryFile)

	upstream, err := testupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	getFreePort := func() int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}

	cfg := config.DefaultConfig()
	cfg.Proxy.Host = "127.0.0.1"
	cfg.Proxy.Port = upstream.Port()
	cfg.Sysproxy.HTTPListen = fmt.Sprintf("127.0.0.1:%d", getFreePort())
	cfg.Sysproxy.SOCKSListen = fmt.Sprintf("127.0.0.1:%d", getFreePort())
	cfg.Health.ProbeInterval = "10s"
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := config.SavePassword(config.CredentialsPath(configPath), ""); err != nil {
		t.Fatal(err)
	}

	sess := New(configPath, statePath)
	sess.SetReconnectBackoffs([]time.Duration{30 * time.Second})

	if err := sess.Start(context.Background()); err != nil {
		t.Fatalf("Start error: %v", err)
	}
	t.Cleanup(func() { _ = sess.Stop("quit") })

	restoreVerify := SetVerifyUpstreamForTest(func(ctx context.Context, cfg config.ProxyConfig, plainSecret string, timeout time.Duration) (time.Duration, error) {
		return 5 * time.Millisecond, nil
	})
	defer restoreVerify()

	prevMin := reconnectKickMinInterval
	reconnectKickMinInterval = 10 * time.Millisecond
	defer func() { reconnectKickMinInterval = prevMin }()

	time.Sleep(30 * time.Millisecond)

	eng := sess.engine
	if eng == nil {
		t.Fatalf("engine is nil")
	}
	eng.EmitEventForTest(engine.Event{
		Type:      engine.EventDisconnected,
		Reason:    "upstream connection dropped",
		Timestamp: time.Now(),
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sess.Phase() != PhaseReconnecting {
		time.Sleep(5 * time.Millisecond)
	}
	if sess.Phase() != PhaseReconnecting {
		t.Fatalf("expected PhaseReconnecting, got %v", sess.Phase())
	}
	time.Sleep(20 * time.Millisecond)

	start := time.Now()
	sess.reconnectKick <- struct{}{}

	reconnected := false
	timer := time.After(3 * time.Second)
loop:
	for {
		select {
		case evt := <-sess.Events():
			if evt.Type == EventReconnected {
				reconnected = true
				break loop
			}
		case <-timer:
			break loop
		}
	}
	if !reconnected {
		t.Fatalf("no EventReconnected within 3s after kick; reconnect loop ignored the network event")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("reconnect after kick took %v, want immediate retry", elapsed)
	}

	st, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !st.ActiveSession || st.Reconnecting {
		t.Fatalf("state after kick reconnect = active:%v reconnecting:%v", st.ActiveSession, st.Reconnecting)
	}
}
