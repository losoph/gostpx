package engine

import (
	"fmt"
	"net"
	"strconv"
	"testing"

	"github.com/losoph/gostpx/internal/config"
)

func freeListenerPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// fallbackGap keeps the two port windows apart so a shared +1 offset never
// aims at the other listener's port.
const fallbackGap = 32

func portFree(t *testing.T, port int) bool {
	t.Helper()
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		if IsAddressInUse(err) {
			return false
		}
		t.Fatal(err)
	}
	_ = l.Close()
	return true
}

func newFallbackFixture(t *testing.T, occupied string) (*Engine, net.Listener, int, int) {
	t.Helper()
	for attempt := 0; attempt < 20; attempt++ {
		httpPort := freeListenerPort(t)
		socksPort := httpPort + fallbackGap
		if socksPort+listenFallbackAttempts > 65535 {
			continue
		}
		if !portFree(t, httpPort) || !portFree(t, socksPort) {
			continue
		}
		// The first fallback pair has to be free, otherwise the engine lands on
		// an offset the assertion cannot predict.
		if !portFree(t, httpPort+1) || !portFree(t, socksPort+1) {
			continue
		}

		cfg := config.DefaultConfig()
		cfg.Sysproxy.HTTPListen = fmt.Sprintf("127.0.0.1:%d", httpPort)
		cfg.Sysproxy.SOCKSListen = fmt.Sprintf("127.0.0.1:%d", socksPort)
		blockerAddr := cfg.Sysproxy.HTTPListen
		if occupied == "socks" {
			blockerAddr = cfg.Sysproxy.SOCKSListen
		}
		blocker, err := net.Listen("tcp", blockerAddr)
		if err != nil {
			if IsAddressInUse(err) {
				continue
			}
			t.Fatal(err)
		}

		eng, err := New(cfg, "")
		if err != nil {
			_ = blocker.Close()
			t.Fatal(err)
		}
		return eng, blocker, httpPort, socksPort
	}
	t.Fatal("could not allocate a stable fallback fixture")
	return nil, nil, 0, 0
}

func assertFallbackPair(t *testing.T, status Status, httpPort, socksPort int) {
	t.Helper()
	_, httpPortText, err := net.SplitHostPort(status.HTTPListen)
	if err != nil {
		t.Fatal(err)
	}
	_, socksPortText, err := net.SplitHostPort(status.SOCKSListen)
	if err != nil {
		t.Fatal(err)
	}
	actualHTTP, _ := strconv.Atoi(httpPortText)
	actualSOCKS, _ := strconv.Atoi(socksPortText)
	offset := actualHTTP - httpPort
	if offset < 1 || offset >= listenFallbackAttempts || actualSOCKS-socksPort != offset {
		t.Fatalf("listeners = %s / %s, want a fallback pair offset from %d/%d", status.HTTPListen, status.SOCKSListen, httpPort, socksPort)
	}
}

func TestEngineStartFallsBackWhenHTTPPortOccupied(t *testing.T) {
	eng, blocker, httpPort, socksPort := newFallbackFixture(t, "http")
	defer blocker.Close()
	if err := eng.Start(); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer eng.Stop()
	assertFallbackPair(t, eng.Status(), httpPort, socksPort)
}

func TestEngineStartFallsBackWhenSOCKS5PortOccupied(t *testing.T) {
	eng, blocker, httpPort, socksPort := newFallbackFixture(t, "socks")
	defer blocker.Close()
	if err := eng.Start(); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer eng.Stop()
	assertFallbackPair(t, eng.Status(), httpPort, socksPort)
}
