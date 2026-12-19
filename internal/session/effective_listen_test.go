package session

import (
	"os"
	"testing"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/state"
)

func TestEffectiveListenAddrsPrefersState(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:8080"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:1080"

	st := state.DefaultState()
	st.ActiveSession = true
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

func TestEffectiveListenAddrsIgnoresInactiveRecord(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Sysproxy.HTTPListen = "127.0.0.1:8080"
	cfg.Sysproxy.SOCKSListen = "127.0.0.1:1080"

	st := state.DefaultState()
	st.HTTPListen = "127.0.0.1:8083"
	st.SOCKSListen = "127.0.0.1:1083"

	httpListen, socksListen := EffectiveListenAddrs(cfg, st)
	if httpListen != "127.0.0.1:8080" || socksListen != "127.0.0.1:1080" {
		t.Fatalf("EffectiveListenAddrs() = %q, %q, want the configured pair after a clean stop", httpListen, socksListen)
	}
}

func TestHasForeignLiveOwner(t *testing.T) {
	foreign := os.Getppid()

	if !HasForeignLiveOwner(&state.State{ActiveSession: true, PID: foreign}) {
		t.Fatalf("HasForeignLiveOwner(PID %d) = false, want the parent process treated as a live owner", foreign)
	}
	if HasForeignLiveOwner(nil) {
		t.Fatal("HasForeignLiveOwner(nil) = true, want false")
	}
	if HasForeignLiveOwner(&state.State{ActiveSession: false, PID: foreign}) {
		t.Fatal("an inactive record must not count as a live owner")
	}
	if HasForeignLiveOwner(&state.State{ActiveSession: true, PID: os.Getpid()}) {
		t.Fatal("this process must not be its own foreign owner")
	}
	if HasForeignLiveOwner(&state.State{ActiveSession: true, PID: 99999999}) {
		t.Fatal("a dead PID must not count as a live owner")
	}
}
