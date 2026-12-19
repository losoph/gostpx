//go:build gostpxtest

package session

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/engine"
	"github.com/losoph/gostpx/internal/state"
	"github.com/losoph/gostpx/internal/sysproxy"
	"github.com/losoph/gostpx/internal/testupstream"
)

// fallbackTestGap keeps the two port windows apart so a shared +1 offset never
// aims at the other listener's port.
const fallbackTestGap = 32

func fallbackTestFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func fallbackTestPortFree(t *testing.T, port int) bool {
	t.Helper()
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		if engine.IsAddressInUse(err) {
			return false
		}
		t.Fatal(err)
	}
	_ = l.Close()
	return true
}

func TestSessionStartUsesFallbackListeners(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.toml")
	statePath := filepath.Join(tmpDir, "state.json")
	dryPath := filepath.Join(tmpDir, "dry.json")
	t.Setenv("GOSTPX_SYSPROXY_DRY", dryPath)
	if err := os.WriteFile(dryPath, []byte(`{"enabled":false}`), 0600); err != nil {
		t.Fatal(err)
	}

	upstream, err := testupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	var (
		cfg       *config.Config
		blocker   net.Listener
		httpPort  int
		socksPort int
	)
	for attempt := 0; attempt < 20; attempt++ {
		httpPort = fallbackTestFreePort(t)
		socksPort = httpPort + fallbackTestGap
		if socksPort+10 > 65535 {
			continue
		}
		// The test upstream keeps its own listener for the whole test: a
		// fallback offset must not aim at it.
		if upstream.Port() >= httpPort && upstream.Port() <= socksPort+10 {
			continue
		}
		if !fallbackTestPortFree(t, httpPort) || !fallbackTestPortFree(t, socksPort) {
			continue
		}
		if !fallbackTestPortFree(t, httpPort+1) || !fallbackTestPortFree(t, socksPort+1) {
			continue
		}

		candidate := config.DefaultConfig()
		candidate.Proxy.Host = "127.0.0.1"
		candidate.Proxy.Port = upstream.Port()
		candidate.Proxy.Type = config.ProxyTypeSOCKS5
		candidate.Sysproxy.HTTPListen = fmt.Sprintf("127.0.0.1:%d", httpPort)
		candidate.Sysproxy.SOCKSListen = fmt.Sprintf("127.0.0.1:%d", socksPort)
		blocker, err = net.Listen("tcp", candidate.Sysproxy.HTTPListen)
		if err != nil {
			if engine.IsAddressInUse(err) {
				continue
			}
			t.Fatal(err)
		}
		cfg = candidate
		break
	}
	if blocker == nil {
		t.Fatal("could not allocate a stable fallback fixture")
	}
	defer blocker.Close()

	if err := config.Save(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := config.SavePassword(config.CredentialsPath(configPath), ""); err != nil {
		t.Fatal(err)
	}

	sess := New(configPath, statePath)
	if err := sess.Start(context.Background()); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer sess.Stop("test cleanup")

	st, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	_, httpText, err := net.SplitHostPort(st.HTTPListen)
	if err != nil {
		t.Fatal(err)
	}
	_, socksText, err := net.SplitHostPort(st.SOCKSListen)
	if err != nil {
		t.Fatal(err)
	}
	actualHTTP, _ := strconv.Atoi(httpText)
	actualSOCKS, _ := strconv.Atoi(socksText)
	offset := actualHTTP - httpPort
	if offset < 1 || offset >= 10 || actualSOCKS-socksPort != offset {
		t.Fatalf("state listeners = %s / %s, want a fallback pair offset from %d/%d", st.HTTPListen, st.SOCKSListen, httpPort, socksPort)
	}

	data, err := os.ReadFile(dryPath)
	if err != nil {
		t.Fatal(err)
	}
	var dry sysproxy.Status
	if err := json.Unmarshal(data, &dry); err != nil {
		t.Fatal(err)
	}
	if !dry.Enabled || dry.HTTPPort != actualHTTP || dry.SOCKSPort != actualSOCKS {
		t.Fatalf("dry sysproxy = %+v, want enabled ports %d/%d", dry, actualHTTP, actualSOCKS)
	}
}
