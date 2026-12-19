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

// fallbackFixture is a config whose configured pair is occupied, so Engine.Start
// must fall back to the next pair (ADR-025).
type fallbackFixture struct {
	configPath string
	statePath  string
	dryPath    string
	httpPort   int
	socksPort  int
}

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

func newFallbackFixture(t *testing.T) *fallbackFixture {
	t.Helper()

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
	t.Cleanup(func() { _ = upstream.Close() })

	for attempt := 0; attempt < 20; attempt++ {
		httpPort := fallbackTestFreePort(t)
		socksPort := httpPort + fallbackTestGap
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

		cfg := config.DefaultConfig()
		cfg.Proxy.Host = "127.0.0.1"
		cfg.Proxy.Port = upstream.Port()
		cfg.Proxy.Type = config.ProxyTypeSOCKS5
		cfg.Sysproxy.HTTPListen = fmt.Sprintf("127.0.0.1:%d", httpPort)
		cfg.Sysproxy.SOCKSListen = fmt.Sprintf("127.0.0.1:%d", socksPort)
		blocker, err := net.Listen("tcp", cfg.Sysproxy.HTTPListen)
		if err != nil {
			if engine.IsAddressInUse(err) {
				continue
			}
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = blocker.Close() })

		if err := config.Save(configPath, cfg); err != nil {
			t.Fatal(err)
		}
		if err := config.SavePassword(config.CredentialsPath(configPath), ""); err != nil {
			t.Fatal(err)
		}
		return &fallbackFixture{
			configPath: configPath,
			statePath:  statePath,
			dryPath:    dryPath,
			httpPort:   httpPort,
			socksPort:  socksPort,
		}
	}
	t.Fatal("could not allocate a stable fallback fixture")
	return nil
}

func readDryStatus(t *testing.T, path string) sysproxy.Status {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var dry sysproxy.Status
	if err := json.Unmarshal(data, &dry); err != nil {
		t.Fatal(err)
	}
	return dry
}

func TestSessionStartUsesFallbackListeners(t *testing.T) {
	fx := newFallbackFixture(t)

	sess := New(fx.configPath, fx.statePath)
	if err := sess.Start(context.Background()); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer sess.Stop("test cleanup")

	st, err := state.Load(fx.statePath)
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
	offset := actualHTTP - fx.httpPort
	if offset < 1 || offset >= 10 || actualSOCKS-fx.socksPort != offset {
		t.Fatalf("state listeners = %s / %s, want a fallback pair offset from %d/%d", st.HTTPListen, st.SOCKSListen, fx.httpPort, fx.socksPort)
	}

	dry := readDryStatus(t, fx.dryPath)
	if !dry.Enabled || dry.HTTPPort != actualHTTP || dry.SOCKSPort != actualSOCKS {
		t.Fatalf("dry sysproxy = %+v, want enabled ports %d/%d", dry, actualHTTP, actualSOCKS)
	}
}

func TestSessionStopUnsetsFallbackListeners(t *testing.T) {
	fx := newFallbackFixture(t)

	sess := New(fx.configPath, fx.statePath)
	if err := sess.Start(context.Background()); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	dry := readDryStatus(t, fx.dryPath)
	if !dry.Enabled {
		t.Fatalf("dry sysproxy not enabled after Start: %+v", dry)
	}

	if err := sess.Stop("user disabled"); err != nil {
		t.Fatalf("Stop() returned error: %v", err)
	}

	dry = readDryStatus(t, fx.dryPath)
	if dry.Enabled {
		t.Fatalf("Stop() left the fallback proxy set: %+v, configured pair was %d/%d", dry, fx.httpPort, fx.socksPort)
	}
	st, err := state.Load(fx.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.ActiveSession || st.PID != 0 {
		t.Fatalf("state still marks an active session: %+v", st)
	}
}
