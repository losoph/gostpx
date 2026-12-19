package session

import (
	"testing"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/state"
)

func TestEffectiveListenAddrsPrefersState(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:8080"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:1080"

	st := state.DefaultState()
	st.HTTPListen = "127.0.0.1:8083"
	httpListen, socksListen := EffectiveListenAddrs(cfg, st)
	if httpListen != "127.0.0.1:8083" || socksListen != "127.0.0.1:1080" {
		t.Fatalf("EffectiveListenAddrs() = %q, %q, want state HTTP with config SOCKS", httpListen, socksListen)
	}

	httpListen, socksListen = EffectiveListenAddrs(cfg, nil)
	if httpListen != "127.0.0.1:8080" || socksListen != "127.0.0.1:1080" {
		t.Fatalf("EffectiveListenAddrs(cfg, nil) = %q, %q, want the configured pair", httpListen, socksListen)
	}
}
