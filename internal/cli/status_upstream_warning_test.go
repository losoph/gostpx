//go:build gostpxtest

package cli

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/state"
	"github.com/losoph/gostpx/internal/sysproxy"
)

func TestStatus_ActiveSessionDeadUpstreamWarnsOnTCPFailure(t *testing.T) {
	// Grab an ephemeral port and immediately close it so TCP dial is refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	st := state.DefaultState()
	st.ActiveSession = true
	st.PID = os.Getpid()
	st.HTTPListen = "127.0.0.1:18080"
	st.SOCKSListen = "127.0.0.1:11080"
	f := newStatusFixture(t, st, sysproxy.Status{
		Enabled: true, HTTPHost: "127.0.0.1", HTTPPort: 18080, Service: "Wi-Fi",
	})
	cfg, _, err := config.Load(f.configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Proxy.Host = "127.0.0.1"
	cfg.Proxy.Port = deadPort
	if err := config.Save(f.configPath, cfg); err != nil {
		t.Fatal(err)
	}

	withStatusFlags(t, false)
	text := captureStdout(func() { _ = runStatus(statusCmd, nil) })
	if !strings.Contains(text, "апстрим не отвечает на TCP") {
		t.Fatalf("expected dead-upstream TCP warning for port %s, got:\n%s", strconv.Itoa(deadPort), text)
	}
	if !strings.Contains(text, "gostpx test") {
		t.Fatalf("expected 'gostpx test' hint in warning, got:\n%s", text)
	}
	if !strings.Contains(text, "🔴") {
		t.Fatalf("expected red indicator when upstream TCP check fails, got:\n%s", text)
	}
}
