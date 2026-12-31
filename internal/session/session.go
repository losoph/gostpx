package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/losoph/gostpx/internal/config"
	"github.com/losoph/gostpx/internal/engine"
	"github.com/losoph/gostpx/internal/netwatch"
	"github.com/losoph/gostpx/internal/state"
	"github.com/losoph/gostpx/internal/sysproxy"
)

var (
	ErrAlreadyActive  = errors.New("сессия уже активна")
	ErrNoProxy        = errors.New("прокси не задан")
	ErrSessionClosing = errors.New("сессия завершается")
)

type Phase string

const (
	PhaseOff          Phase = "off"
	PhaseConnected    Phase = "connected"
	PhaseNetworkDown  Phase = "network_down"
	PhaseReconnecting Phase = "reconnecting"
)

type EventType string

const (
	EventConnected    EventType = "connected"
	EventDisconnected EventType = "disconnected"
	EventConfigReload EventType = "config_reload"
	EventReconnected  EventType = "reconnected"
	EventNetworkDown  EventType = "network_down"
	EventNetworkUp    EventType = "network_up"
)

type Event struct {
	Type   EventType
	Reason string
	RTT    time.Duration
}

type ReconnectInfo struct {
	Attempt    int
	Next       time.Time
	LastReason string
}

// Session manages the engine, sysproxy, configuration hot-reloading,
// and state synchronization for a proxy session.
type Session struct {
	mu sync.Mutex

	closing atomic.Bool

	configPath string
	statePath  string

	cfg         *config.Config
	plainSecret string

	pendingCfg        *config.Config
	restartPending    bool
	restarting        bool
	reconnectStarting bool
	stopRequested     bool
	stopReason        string

	engine  *engine.Engine
	watcher *engine.ConfigWatcher

	reconnectCancel   context.CancelFunc
	reconnectAttempt  int
	nextReconnect     time.Time
	reconnectReason   string
	reconnectBackoffs []time.Duration
	networkDown       bool

	reconnectKick chan struct{}
	netWatcher    *netwatch.Watcher
	netWatchDone  chan struct{}

	pidIdentity string

	active bool
	events chan Event

	cachedIP         string
	cachedCountry    string
	cachedIPTime     time.Time
	cachedIPWasProxy bool

	OnConfigReload func(newCfg *config.Config, requiresRestart bool)
	OnConfigError  func(err error, issues []config.Issue)
}

// New creates a new unstarted session manager.
func New(configPath, statePath string) *Session {
	return &Session{
		configPath:    configPath,
		statePath:     statePath,
		events:        make(chan Event, 16),
		reconnectKick: make(chan struct{}, 1),
	}
}

// Events returns the channel receiving session lifecycle events.
func (s *Session) Events() <-chan Event {
	return s.events
}

func (s *Session) emitEvent(e Event) {
	select {
	case s.events <- e:
	default:
	}
}

// RestartPending returns whether configuration or credentials changed
// while a session is active and requires restarting the session.
func (s *Session) RestartPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active && s.restartPending
}

// PendingConfig returns the pending configuration if a restart is pending.
func (s *Session) PendingConfig() *config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pendingCfg
}

// Phase returns the current operational phase of the session:
// PhaseConnected, PhaseNetworkDown, PhaseReconnecting, or PhaseOff.
func (s *Session) Phase() Phase {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reconnectCancel != nil {
		return PhaseReconnecting
	}
	if s.active {
		if s.networkDown {
			return PhaseNetworkDown
		}
		return PhaseConnected
	}
	return PhaseOff
}

// ReconnectInfo returns information about the current reconnection loop.
func (s *Session) ReconnectInfo() ReconnectInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ReconnectInfo{
		Attempt:    s.reconnectAttempt,
		Next:       s.nextReconnect,
		LastReason: s.reconnectReason,
	}
}

var defaultReconnectBackoffs = []time.Duration{
	5 * time.Second,
	10 * time.Second,
	20 * time.Second,
	40 * time.Second,
	60 * time.Second,
}

// SetReconnectBackoffs overrides the reconnection backoff intervals for tests.
func (s *Session) SetReconnectBackoffs(backoffs []time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reconnectBackoffs = backoffs
}

func (s *Session) getReconnectBackoffs() []time.Duration {
	if len(s.reconnectBackoffs) > 0 {
		return s.reconnectBackoffs
	}
	return defaultReconnectBackoffs
}

func (s *Session) cancelReconnectLocked() {
	if s.reconnectCancel != nil {
		s.reconnectCancel()
		s.reconnectCancel = nil
	}
	s.reconnectAttempt = 0
	s.nextReconnect = time.Time{}
	s.reconnectReason = ""
	if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
		if st, _ := state.Load(s.statePath); st != nil && (st.Reconnecting || st.ReconnectAttempt != 0) {
			if st.PID == os.Getpid() || st.PID == 0 || !checkPIDAlive(st.PID) {
				st.Reconnecting = false
				st.ReconnectAttempt = 0
				st.NextReconnect = time.Time{}
				if !s.active {
					st.PID = 0
					st.PIDIdentity = ""
				}
				_ = state.Save(s.statePath, st)
			}
		}
		unlock()
	}
}

// reconnectKickMinInterval bounds how often network hints may trigger an
// immediate VerifyUpstream when the reconnect loop is waiting between attempts.
var reconnectKickMinInterval = 500 * time.Millisecond

func (s *Session) ownPIDIdentity() string {
	if s.pidIdentity != "" {
		return s.pidIdentity
	}
	id, _ := currentProcessIdentity(os.Getpid())
	return id
}

// ensureNetWatchLocked starts the network hint watcher once for this session.
// Events only kick the reconnect loop; they are not treated as proof of working
// connectivity (ADR-027).
func (s *Session) ensureNetWatchLocked() {
	if s.netWatcher != nil || s.closing.Load() {
		return
	}
	w, err := netwatch.New()
	if err != nil {
		return
	}
	s.netWatcher = w
	done := make(chan struct{})
	s.netWatchDone = done
	go func() {
		events := w.Events()
		for {
			select {
			case <-done:
				return
			case _, ok := <-events:
				if !ok {
					return
				}
				select {
				case s.reconnectKick <- struct{}{}:
				default:
				}
			}
		}
	}()
}

// stopNetWatchLocked closes the watcher and waits for its goroutines.
func (s *Session) stopNetWatchLocked() {
	if s.netWatcher == nil {
		return
	}
	w := s.netWatcher
	s.netWatcher = nil
	if s.netWatchDone != nil {
		close(s.netWatchDone)
		s.netWatchDone = nil
	}
	_ = w.Close()
}

func (s *Session) handleConfigReload(newCfg *config.Config, requiresRestart bool) {
	s.mu.Lock()
	credPath := config.CredentialsPath(s.configPath)
	currPass, _ := config.LoadProfilePassword(credPath, newCfg.ActiveProfileName())

	// If credentials changed as well, mark restart required
	if currPass != s.plainSecret {
		requiresRestart = true
	}

	if requiresRestart && s.active {
		s.restartPending = true
		s.pendingCfg = newCfg
	} else {
		runtimeCfg := *newCfg
		if s.engine != nil {
			status := s.engine.Status()
			if status.HTTPListen != "" {
				runtimeCfg.Sysproxy.HTTPListen = status.HTTPListen
			}
			if status.SOCKSListen != "" {
				runtimeCfg.Sysproxy.SOCKSListen = status.SOCKSListen
			}
		}
		s.cfg = &runtimeCfg
		s.plainSecret = currPass
		s.restartPending = false
		s.pendingCfg = nil
	}
	s.mu.Unlock()

	if s.OnConfigReload != nil {
		s.OnConfigReload(newCfg, requiresRestart)
	}
	s.emitEvent(Event{Type: EventConfigReload})
}

// Start validates configuration, launches the engine, enables system proxy,
// and begins monitoring connections and config file changes.
func (s *Session) Start(ctx context.Context) error {
	return s.startWithSnapshot(ctx, nil, "", "", false)
}

// rollbackSession rolls back sysproxy to snap using the provided listen addresses, stops eng if created,
// resets state.json to inactive (ActiveSession=false, PID=0, Reconnecting=false), clears session active state,
// and emits EventDisconnected.
// Must be called with s.mu held.
func (s *Session) rollbackSession(
	snap *sysproxy.Snapshot,
	httpListen, socksListen string,
	eng *engine.Engine,
	reason string,
) {
	if eng != nil {
		_ = eng.Stop()
	}
	if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
		var unsetErr error
		if snap != nil {
			unsetErr = sysproxy.Unset(snap, httpListen, socksListen)
		}

		st, _ := state.Load(s.statePath)
		if st == nil {
			st = state.DefaultState()
		}
		st.ActiveSession = false
		st.PID = 0
		st.PIDIdentity = ""
		st.SessionID = ""
		st.LastDisconnectReason = reason
		st.CachedExternalIP = ""
		st.CachedCountry = ""
		st.NetworkDown = false
		st.Reconnecting = false
		st.ReconnectAttempt = 0
		st.NextReconnect = time.Time{}
		if unsetErr != nil {
			// Keep the snapshot and the exact addresses used for cleanup so a later
			// recovery attempt can still match the remaining system proxy.
			st.SysproxySnapshot = snap
			st.HTTPListen = httpListen
			st.SOCKSListen = socksListen
		} else {
			st.SysproxySnapshot = nil
			st.HTTPListen = ""
			st.SOCKSListen = ""
		}
		_ = state.Save(s.statePath, st)
		unlock()
	}
	// If the state lock failed, proxy and state.json are left untouched for
	// explicit recovery; local session fields are still cleared below.

	s.restartPending = false
	s.pendingCfg = nil
	s.active = false
	s.engine = nil
	s.restarting = false
	s.reconnectStarting = false
	s.stopRequested = false
	s.stopReason = ""
	s.reconnectAttempt = 0
	s.nextReconnect = time.Time{}
	s.reconnectReason = ""
	s.cachedIP = ""
	s.cachedCountry = ""
	s.cachedIPTime = time.Time{}

	s.emitEvent(Event{Type: EventDisconnected, Reason: reason})
}

// rollbackRestart rolls back sysproxy to origSnap using the old listen addresses, stops eng if created,
// resets state.json to inactive (ActiveSession=false, PID=0), clears session active state, and emits EventDisconnected.
// Must be called with s.mu held.
func (s *Session) rollbackRestart(
	origSnap *sysproxy.Snapshot,
	oldHTTPListen, oldSOCKSListen string,
	eng *engine.Engine,
	reason string,
) {
	s.rollbackSession(origSnap, oldHTTPListen, oldSOCKSListen, eng, reason)
}

// Restart re-initializes the session with the latest configuration and credentials from disk,
// stopping the old engine and starting the new one without losing the pre-session sysproxy snapshot (ADR-015).
func (s *Session) Restart(ctx context.Context) error {
	s.mu.Lock()
	if s.closing.Load() {
		s.mu.Unlock()
		return ErrSessionClosing
	}
	if s.restarting {
		s.mu.Unlock()
		return errors.New("restart in progress")
	}

	if !s.active {
		cfg, _, err := config.Load(s.configPath)
		if err == nil && cfg != nil && cfg.Mode == config.ModeOff {
			s.cancelReconnectLocked()
			if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
				st, _ := state.Load(s.statePath)
				if st != nil {
					isForeign := checkPIDAlive(st.PID) && st.PID != os.Getpid()
					if !isForeign && (st.PID == os.Getpid() || st.PID == 0) {
						if st.Reconnecting || st.ReconnectAttempt != 0 {
							st.Reconnecting = false
							st.ReconnectAttempt = 0
							st.NextReconnect = time.Time{}
							st.LastDisconnectReason = "user disabled"
							st.PID = 0
							st.PIDIdentity = ""
							_ = state.Save(s.statePath, st)
						}
					}
				}
				unlock()
			}
			s.emitEvent(Event{Type: EventDisconnected, Reason: "user disabled"})
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
		return s.Start(ctx)
	}

	s.restarting = true
	s.stopRequested = false
	s.stopReason = ""
	defer func() {
		s.mu.Lock()
		s.restarting = false
		s.stopRequested = false
		s.stopReason = ""
		s.mu.Unlock()
	}()

	// 1. Preserve the existing sysproxy snapshot from state.json
	var origSnap *sysproxy.Snapshot
	st, _ := state.Load(s.statePath)
	if st != nil && st.SysproxySnapshot != nil {
		origSnap = st.SysproxySnapshot
	}

	oldHTTPListen := ""
	oldSOCKSListen := ""
	if s.cfg != nil {
		oldHTTPListen = s.cfg.Sysproxy.HTTPListen
		oldSOCKSListen = s.cfg.Sysproxy.SOCKSListen
	}

	// 2. Stop old watcher and engine
	if s.watcher != nil {
		s.watcher.Stop()
		s.watcher = nil
	}
	oldEng := s.engine
	s.engine = nil
	s.active = false
	s.mu.Unlock()

	if oldEng != nil {
		_ = oldEng.Stop()
	}

	hookRestartBeforeStart()

	return s.startWithSnapshot(ctx, origSnap, oldHTTPListen, oldSOCKSListen, true)
}

func (s *Session) startWithSnapshot(ctx context.Context, origSnap *sysproxy.Snapshot, oldHTTPListen, oldSOCKSListen string, isRestart bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cancelReconnectLocked()

	if s.restarting && origSnap == nil && !isRestart {
		return errors.New("restart in progress")
	}

	if s.closing.Load() {
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, "session closing")
		} else {
			s.rollbackSession(nil, "", "", nil, "session closing")
		}
		return ErrSessionClosing
	}

	if s.stopRequested {
		reason := s.stopReason
		if reason == "" {
			reason = "user disabled"
		}
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, reason)
		} else {
			s.rollbackSession(nil, "", "", nil, reason)
		}
		return errors.New(reason)
	}

	if s.active {
		return ErrAlreadyActive
	}

	// 1. Check existing state (ignore own PID if restarting)
	st, _ := state.Load(s.statePath)
	if st == nil {
		st = state.DefaultState()
	}
	if st.ActiveSession && RecordOwnerLiveness(st) != OwnerDead && !(isRestart && st.PID == os.Getpid()) {
		return fmt.Errorf("%w (PID %d)", ErrAlreadyActive, st.PID)
	}

	// 2. Load and validate config
	cfg, issues, err := config.Load(s.configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg = config.DefaultConfig()
			if err := config.Save(s.configPath, cfg); err != nil {
				if origSnap != nil {
					s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, err.Error())
				}
				return fmt.Errorf("сохранение дефолтного конфига: %w", err)
			}
		} else {
			if origSnap != nil {
				s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, err.Error())
			}
			return fmt.Errorf("загрузка конфига: %w", err)
		}
	}
	if isRestart && cfg != nil && cfg.Mode == config.ModeOff {
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, "user disabled")
		} else {
			s.rollbackSession(nil, "", "", nil, "user disabled")
		}
		return nil
	}
	if cfg.Proxy.Host == "" {
		err := fmt.Errorf("%w: укажите его командой gostpx set socks5://host:port (конфиг: %s)", ErrNoProxy, s.configPath)
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, err.Error())
		}
		return err
	}
	for _, issue := range issues {
		if !issue.IsWarning {
			err := fmt.Errorf("ошибка валидации конфига: %s", issue)
			if origSnap != nil {
				s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, err.Error())
			}
			return err
		}
	}

	// 3. Load credentials (ADR-011, ADR-023)
	credPath := config.CredentialsPath(s.configPath)
	plainSecret, err := config.LoadProfilePassword(credPath, cfg.ActiveProfileName())
	if err != nil {
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, err.Error())
		}
		return fmt.Errorf("чтение пароля: %w", err)
	}

	sessionID, err := newSessionID()
	if err != nil {
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, err.Error())
		}
		return fmt.Errorf("генерация идентификатора сессии: %w", err)
	}
	pidIdentity, idErr := currentProcessIdentity(os.Getpid())
	if idErr == nil && pidIdentity == "" {
		idErr = errors.New("пустая идентичность процесса")
	}
	if idErr != nil {
		if processIdentitySupported {
			if origSnap != nil {
				s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, idErr.Error())
			}
			return fmt.Errorf("идентичность процесса: %w", idErr)
		}
		// OS without process identity support: fall back to PID-only mode.
		pidIdentity = ""
	}

	// 4. Pre-flight handshake verification (A1)
	initialRTT, err := func() (time.Duration, error) {
		s.mu.Unlock()
		defer s.mu.Lock()
		hookBeforeVerifyUpstream()
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return doVerifyUpstream(probeCtx, cfg.Proxy, plainSecret, 5*time.Second)
	}()

	if s.closing.Load() {
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, "session closing")
		} else {
			s.rollbackSession(nil, "", "", nil, "session closing")
		}
		return ErrSessionClosing
	}
	if s.stopRequested {
		reason := s.stopReason
		if reason == "" {
			reason = "user disabled"
		}
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, reason)
		} else {
			s.rollbackSession(nil, "", "", nil, reason)
		}
		return errors.New(reason)
	}
	if err != nil {
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, err.Error())
		}
		s.restartPending = false
		s.pendingCfg = nil
		return fmt.Errorf("проверка прокси не удалась: %w", err)
	}

	// 5. Create and start engine
	eng, err := engine.New(cfg, plainSecret)
	if err != nil {
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, nil, err.Error())
		}
		return fmt.Errorf("создание движка: %w", err)
	}
	if err := eng.Start(); err != nil {
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, eng, err.Error())
		}
		return fmt.Errorf("запуск движка: %w", err)
	}
	engStatus := eng.Status()
	httpListen := engStatus.HTTPListen
	socksListen := engStatus.SOCKSListen

	if s.closing.Load() {
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, eng, "session closing")
		} else {
			s.rollbackSession(nil, "", "", eng, "session closing")
		}
		return ErrSessionClosing
	}
	if s.stopRequested {
		reason := s.stopReason
		if reason == "" {
			reason = "user disabled"
		}
		if origSnap != nil {
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, eng, reason)
		} else {
			s.rollbackSession(nil, "", "", eng, reason)
		}
		return errors.New(reason)
	}

	// 6. Set system proxy (ADR-015: capture snapshot before modifying system settings, or reuse preserved)
	unlockState, lockErr := state.Lock(s.statePath)
	if lockErr != nil {
		_ = eng.Stop()
		return fmt.Errorf("блокировка состояния: %w", lockErr)
	}
	lockReleased := false
	releaseStateLock := func() {
		if !lockReleased {
			lockReleased = true
			unlockState()
		}
	}
	defer releaseStateLock()
	// Ownership re-check under the inter-process lock: another process may have
	// become the active owner while this one was starting the engine.
	curSt, loadErr := state.Load(s.statePath)
	if loadErr != nil {
		releaseStateLock()
		_ = eng.Stop()
		return fmt.Errorf("перечитывание состояния: %w", loadErr)
	}
	if curSt != nil && curSt.ActiveSession && RecordOwnerLiveness(curSt) != OwnerDead && !(isRestart && curSt.PID == os.Getpid()) {
		releaseStateLock()
		_ = eng.Stop()
		return fmt.Errorf("%w (PID %d)", ErrAlreadyActive, curSt.PID)
	}
	var snap *sysproxy.Snapshot
	if origSnap != nil {
		snap = origSnap
	} else {
		var snapErr error
		snap, snapErr = sysproxy.TakeSnapshot()
		if snapErr != nil {
			releaseStateLock()
			_ = eng.Stop()
			return fmt.Errorf("take system proxy snapshot: %w", snapErr)
		}
		// Always sanitize: even on a fresh start the snapshot may capture a stale
		// proxy pointing at our own listener ports, which Stop would restore as a self-proxy.
		// Only the actual bound addresses (old and current) are our listeners: a
		// foreign proxy on the configured fallback conflict port must survive.
		if snap != nil {
			sysproxy.SanitizeSnapshot(snap, oldHTTPListen, oldSOCKSListen, httpListen, socksListen)
		}
	}

	if err := sysproxy.Set(httpListen, socksListen); err != nil {
		releaseStateLock()
		if origSnap != nil {
			if httpListen != oldHTTPListen || socksListen != oldSOCKSListen {
				_ = sysproxy.Unset(origSnap, httpListen, socksListen)
			}
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, eng, err.Error())
		} else {
			_ = eng.Stop()
			_ = sysproxy.Unset(snap, httpListen, socksListen)
		}
		return fmt.Errorf("установка системного прокси: %w", err)
	}

	// If session was closed during sysproxy.Set, immediately roll back sysproxy and engine
	if s.closing.Load() {
		releaseStateLock()
		if origSnap != nil {
			if httpListen != oldHTTPListen || socksListen != oldSOCKSListen {
				_ = sysproxy.Unset(origSnap, httpListen, socksListen)
			}
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, eng, "session closing")
		} else {
			s.rollbackSession(snap, httpListen, socksListen, eng, "session closing")
		}
		return ErrSessionClosing
	}
	if s.stopRequested {
		reason := s.stopReason
		if reason == "" {
			reason = "user disabled"
		}
		releaseStateLock()
		if origSnap != nil {
			if httpListen != oldHTTPListen || socksListen != oldSOCKSListen {
				_ = sysproxy.Unset(origSnap, httpListen, socksListen)
			}
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, eng, reason)
		} else {
			s.rollbackSession(snap, httpListen, socksListen, eng, reason)
		}
		return errors.New(reason)
	}

	// 7. Update state.json
	st.ActiveSession = true
	st.PID = os.Getpid()
	st.PIDIdentity = pidIdentity
	st.SessionID = sessionID
	st.Mode = config.ModeSysproxy
	st.HTTPListen = httpListen
	st.SOCKSListen = socksListen
	st.LastConnected = time.Now()
	st.LastDisconnectReason = ""
	st.CachedExternalIP = ""
	st.CachedCountry = ""
	st.SysproxySnapshot = snap
	st.NetworkDown = false
	st.Reconnecting = false
	st.ReconnectAttempt = 0
	st.NextReconnect = time.Time{}
	if err := state.Save(s.statePath, st); err != nil {
		releaseStateLock()
		if origSnap != nil {
			if httpListen != oldHTTPListen || socksListen != oldSOCKSListen {
				_ = sysproxy.Unset(origSnap, httpListen, socksListen)
			}
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, eng, err.Error())
		} else {
			s.rollbackSession(snap, httpListen, socksListen, eng, err.Error())
		}
		return fmt.Errorf("сохранение состояния сессии: %w", err)
	}

	// Final check under the state lock: if stop was requested right before
	// commit, release the lock and roll back.
	if s.closing.Load() {
		releaseStateLock()
		if origSnap != nil {
			if httpListen != oldHTTPListen || socksListen != oldSOCKSListen {
				_ = sysproxy.Unset(origSnap, httpListen, socksListen)
			}
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, eng, "session closing")
		} else {
			s.rollbackSession(snap, httpListen, socksListen, eng, "session closing")
		}
		return ErrSessionClosing
	}
	if s.stopRequested {
		reason := s.stopReason
		if reason == "" {
			reason = "user disabled"
		}
		releaseStateLock()
		if origSnap != nil {
			if httpListen != oldHTTPListen || socksListen != oldSOCKSListen {
				_ = sysproxy.Unset(origSnap, httpListen, socksListen)
			}
			s.rollbackRestart(origSnap, oldHTTPListen, oldSOCKSListen, eng, reason)
		} else {
			s.rollbackSession(snap, httpListen, socksListen, eng, reason)
		}
		return errors.New(reason)
	}
	releaseStateLock()

	runtimeCfg := *cfg
	runtimeCfg.Sysproxy.HTTPListen = httpListen
	runtimeCfg.Sysproxy.SOCKSListen = socksListen
	s.cfg = &runtimeCfg
	s.plainSecret = plainSecret
	s.pidIdentity = pidIdentity
	s.engine = eng
	s.active = true
	s.restarting = false
	s.reconnectStarting = false
	s.stopRequested = false
	s.stopReason = ""
	s.restartPending = false
	s.pendingCfg = nil
	s.cachedIP = ""
	s.cachedIPTime = time.Time{}

	// 8. Start config hot reload watcher
	watcher, _ := engine.NewConfigWatcher(
		s.configPath,
		cfg,
		s.handleConfigReload,
		func(err error, issues []config.Issue) {
			if s.OnConfigError != nil {
				s.OnConfigError(err, issues)
			}
		},
	)
	if watcher != nil {
		_ = watcher.Start()
		s.watcher = watcher
	}

	// 9. Monitor engine events (fast disconnect detection per ARCHITECTURE §7)
	s.ensureNetWatchLocked()
	go s.monitorEngineEvents(eng)

	s.emitEvent(Event{Type: EventConnected, RTT: initialRTT})
	return nil
}

func (s *Session) monitorEngineEvents(eng *engine.Engine) {
	for evt := range eng.Events() {
		switch evt.Type {
		case engine.EventNetworkDown:
			s.mu.Lock()
			if s.engine == eng && s.active {
				s.networkDown = true
				if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
					st, _ := state.Load(s.statePath)
					if st != nil {
						st.NetworkDown = true
						_ = state.Save(s.statePath, st)
					}
					unlock()
				}
			}
			s.mu.Unlock()
			s.emitEvent(Event{Type: EventNetworkDown, Reason: evt.Reason})

		case engine.EventNetworkUp:
			s.mu.Lock()
			if s.engine == eng && s.active {
				s.networkDown = false
				if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
					st, _ := state.Load(s.statePath)
					if st != nil {
						st.NetworkDown = false
						_ = state.Save(s.statePath, st)
					}
					unlock()
				}
			}
			s.mu.Unlock()
			s.emitEvent(Event{Type: EventNetworkUp, Reason: evt.Reason})

		case engine.EventDisconnected:
			s.mu.Lock()
			if !s.active || s.engine != eng {
				s.mu.Unlock()
				return
			}
			s.active = false
			s.networkDown = false
			s.restartPending = false
			s.pendingCfg = nil
			s.cachedIP = ""
			s.cachedCountry = ""
			s.cachedIPTime = time.Time{}

			var snap *sysproxy.Snapshot
			var httpListen, socksListen string
			st, _ := state.Load(s.statePath)
			if st != nil {
				snap = st.SysproxySnapshot
			}
			if s.cfg != nil {
				httpListen = s.cfg.Sysproxy.HTTPListen
				socksListen = s.cfg.Sysproxy.SOCKSListen
			}
			unlockState, lockErr := state.Lock(s.statePath)
			if lockErr != nil {
				// Without the state lock do not touch the system proxy or state.json:
				// leave the record for explicit recovery (ADR-027).
				fmt.Fprintf(os.Stderr, "gostpx: блокировка состояния при обрыве: %v — прокси и state не изменены\n", lockErr)
				if s.watcher != nil {
					s.watcher.Stop()
					s.watcher = nil
				}
				s.stopNetWatchLocked()
				_ = eng.Stop()
				s.engine = nil
				s.mu.Unlock()
				s.emitEvent(Event{Type: EventDisconnected, Reason: evt.Reason})
				return
			}
			unsetErr := sysproxy.Unset(snap, httpListen, socksListen)
			if unsetErr != nil {
				fmt.Fprintf(os.Stderr, "gostpx: ошибка снятия системного прокси при обрыве соединения: %v\n", unsetErr)
			}

			if s.watcher != nil {
				s.watcher.Stop()
				s.watcher = nil
			}
			_ = eng.Stop()
			s.engine = nil

			if st == nil {
				st = state.DefaultState()
			}
			st.ActiveSession = false
			st.PID = 0
			st.PIDIdentity = ""
			st.SessionID = ""
			st.NetworkDown = false
			if unsetErr != nil {
				st.LastDisconnectReason = fmt.Sprintf("%s (ошибка снятия прокси: %v)", evt.Reason, unsetErr)
				// Keep snapshot and bound addresses for a later recovery attempt.
				st.SysproxySnapshot = snap
				st.HTTPListen = httpListen
				st.SOCKSListen = socksListen
			} else {
				st.LastDisconnectReason = evt.Reason
				st.SysproxySnapshot = nil
				st.HTTPListen = ""
				st.SOCKSListen = ""
			}
			st.CachedExternalIP = ""
			st.CachedCountry = ""
			if err := state.Save(s.statePath, st); err != nil {
				fmt.Fprintf(os.Stderr, "gostpx: ошибка сохранения состояния при обрыве соединения: %v\n", err)
			}
			unlockState()

			// Check auto-reconnect eligibility:
			// Not user-stopped, not auth rejected, not config error, not restartPending
			isStoppedByUser := s.stopRequested || s.closing.Load() || evt.Reason == "stopped" || evt.Reason == "user disabled" || evt.Reason == "quit" || evt.Reason == "signal" || evt.Reason == "shutdown"
			isAuthFailed := strings.Contains(evt.Reason, "отказ в авторизации")
			isConfigError := strings.Contains(evt.Reason, "валидаци") || strings.Contains(evt.Reason, "конфиг")

			shouldReconnect := !isStoppedByUser && !isAuthFailed && !isConfigError && !s.restartPending

			if shouldReconnect {
				s.startReconnectLoopLocked(st.LastDisconnectReason)
			}
			s.mu.Unlock()

			s.emitEvent(Event{Type: EventDisconnected, Reason: evt.Reason})
			return
		}
	}
}

func (s *Session) startReconnectLoopLocked(lastReason string) {
	if s.closing.Load() || s.stopRequested || s.restartPending {
		return
	}
	s.cancelReconnectLocked()
	// Drop a stale kick from before this loop started.
	select {
	case <-s.reconnectKick:
	default:
	}
	s.ensureNetWatchLocked()

	ctx, cancel := context.WithCancel(context.Background())
	s.reconnectCancel = cancel
	s.reconnectReason = lastReason
	s.reconnectAttempt = 1

	backoffs := s.getReconnectBackoffs()
	delay := backoffs[0]
	nextTime := time.Now().Add(delay)
	s.nextReconnect = nextTime

	if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
		st, _ := state.Load(s.statePath)
		st.PID = os.Getpid()
		st.PIDIdentity = s.ownPIDIdentity()
		st.Reconnecting = true
		st.ReconnectAttempt = 1
		st.NextReconnect = nextTime
		st.NetworkDown = false
		if st.LastDisconnectReason == "" || !strings.Contains(st.LastDisconnectReason, "ошибка снятия прокси") {
			st.LastDisconnectReason = lastReason
		}
		_ = state.Save(s.statePath, st)
		unlock()
	}

	cfg := s.cfg
	plainSecret := s.plainSecret

	go s.runReconnectLoop(ctx, cfg, plainSecret, backoffs)
}

func (s *Session) runReconnectLoop(ctx context.Context, cfg *config.Config, plainSecret string, backoffs []time.Duration) {
	attempt := 1
	var lastProbe time.Time

	for {
		s.mu.Lock()
		curAttempt := s.reconnectAttempt
		s.mu.Unlock()

		delay := defaultReconnectBackoffs[0]
		if len(backoffs) > 0 {
			delayIndex := curAttempt - 1
			if delayIndex < 0 {
				delayIndex = 0
			} else if delayIndex >= len(backoffs) {
				delayIndex = len(backoffs) - 1
			}
			delay = backoffs[delayIndex]
		}

		timer := time.NewTimer(delay)
		kicked := false
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-s.reconnectKick:
			timer.Stop()
			kicked = true
			// A network hint must not turn into a probe storm: keep a small
			// minimum interval between upstream verifications.
			if wait := reconnectKickMinInterval - time.Since(lastProbe); wait > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
		}

		s.mu.Lock()
		if kicked {
			attempt = 1
			if ctx.Err() == nil {
				s.reconnectAttempt = 1
			}
		}
		if s.closing.Load() || s.stopRequested || s.restartPending || ctx.Err() != nil {
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()

		if cfg == nil {
			s.mu.Lock()
			s.cancelReconnectLocked()
			if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
				st, _ := state.Load(s.statePath)
				st.PID = 0
				st.PIDIdentity = ""
				st.Reconnecting = false
				st.ReconnectAttempt = 0
				st.NextReconnect = time.Time{}
				st.LastDisconnectReason = "нет конфига"
				_ = state.Save(s.statePath, st)
				unlock()
			}
			s.mu.Unlock()
			return
		}

		// Verify upstream reachability
		verifyTimeout := 5 * time.Second
		if delay < verifyTimeout && delay > 0 {
			verifyTimeout = delay
		}
		verifyCtx, verifyCancel := context.WithTimeout(ctx, verifyTimeout)
		rtt, err := doVerifyUpstream(verifyCtx, cfg.Proxy, plainSecret, verifyTimeout)
		verifyCancel()
		lastProbe = time.Now()

		if ctx.Err() != nil {
			return
		}

		if err != nil {
			if errors.Is(err, engine.ErrCredentialsRejected) || strings.Contains(err.Error(), "отказ в авторизации") {
				s.mu.Lock()
				s.cancelReconnectLocked()
				if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
					st, _ := state.Load(s.statePath)
					st.PID = 0
					st.PIDIdentity = ""
					st.Reconnecting = false
					st.ReconnectAttempt = 0
					st.NextReconnect = time.Time{}
					st.LastDisconnectReason = fmt.Sprintf("отказ в авторизации: %v", err)
					_ = state.Save(s.statePath, st)
					unlock()
				}
				s.mu.Unlock()
				return
			}

			// Failed probe, advance to next attempt
			attempt++
			nextDelayIndex := attempt - 1
			if nextDelayIndex >= len(backoffs) {
				nextDelayIndex = len(backoffs) - 1
			}
			nextDelay := backoffs[nextDelayIndex]
			nextTime := time.Now().Add(nextDelay)

			s.mu.Lock()
			if ctx.Err() != nil {
				s.mu.Unlock()
				return
			}
			s.reconnectAttempt = attempt
			s.nextReconnect = nextTime
			s.reconnectReason = err.Error()

			if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
				st, _ := state.Load(s.statePath)
				st.PID = os.Getpid()
				st.PIDIdentity = s.ownPIDIdentity()
				st.Reconnecting = true
				st.ReconnectAttempt = attempt
				st.NextReconnect = nextTime
				st.LastDisconnectReason = err.Error()
				_ = state.Save(s.statePath, st)
				unlock()
			}
			s.mu.Unlock()
			continue
		}

		// VerifyUpstream succeeded! Now start the session
		s.mu.Lock()
		if s.closing.Load() || s.stopRequested || s.restartPending || ctx.Err() != nil {
			s.mu.Unlock()
			return
		}
		s.reconnectCancel = nil
		s.reconnectAttempt = 0
		s.nextReconnect = time.Time{}
		s.reconnectReason = ""
		s.reconnectStarting = true
		s.stopRequested = false
		s.stopReason = ""
		s.mu.Unlock()

		startErr := s.Start(context.Background())
		if startErr != nil {
			s.mu.Lock()
			s.reconnectStarting = false
			if s.closing.Load() || s.stopRequested || s.restartPending || strings.Contains(startErr.Error(), "user disabled") || strings.Contains(startErr.Error(), "session closing") {
				s.stopRequested = false
				s.stopReason = ""
				s.mu.Unlock()
				return
			}

			// If Start failed, continue reconnect loop
			attempt++
			nextDelayIndex := attempt - 1
			if nextDelayIndex >= len(backoffs) {
				nextDelayIndex = len(backoffs) - 1
			}
			nextDelay := backoffs[nextDelayIndex]
			nextTime := time.Now().Add(nextDelay)

			newCtx, cancel := context.WithCancel(context.Background())
			ctx = newCtx
			s.reconnectCancel = cancel
			s.reconnectAttempt = attempt
			s.nextReconnect = nextTime
			s.reconnectReason = startErr.Error()

			if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
				st, _ := state.Load(s.statePath)
				st.PID = os.Getpid()
				st.PIDIdentity = s.ownPIDIdentity()
				st.Reconnecting = true
				st.ReconnectAttempt = attempt
				st.NextReconnect = nextTime
				st.LastDisconnectReason = startErr.Error()
				_ = state.Save(s.statePath, st)
				unlock()
			}
			s.mu.Unlock()
			continue
		}

		// Successfully reconnected!
		s.mu.Lock()
		s.reconnectStarting = false
		if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
			st, _ := state.Load(s.statePath)
			st.Reconnecting = false
			st.ReconnectAttempt = 0
			st.NextReconnect = time.Time{}
			_ = state.Save(s.statePath, st)
			unlock()
		}
		s.mu.Unlock()

		s.emitEvent(Event{
			Type:   EventReconnected,
			Reason: "reconnected",
			RTT:    rtt,
		})
		return
	}
}

// SetClosing sets the atomic closing flag so any current or subsequent Start will immediately abort and roll back.
func (s *Session) SetClosing() {
	s.closing.Store(true)
	s.mu.Lock()
	s.cancelReconnectLocked()
	s.stopNetWatchLocked()
	s.mu.Unlock()
}

// IsClosing returns true if the session is shutting down.
func (s *Session) IsClosing() bool {
	return s.closing.Load()
}

// ResetClosing resets the closing flag (used in tests).
func (s *Session) ResetClosing() {
	s.closing.Store(false)
}

// Stop unconditionally unsets system proxy, stops engine and watchers, and updates state.
func (s *Session) Stop(reason string) error {
	if reason == "shutdown" || reason == "signal" || reason == "quit" {
		s.closing.Store(true)
	}
	s.mu.Lock()

	s.cancelReconnectLocked()
	s.stopNetWatchLocked()
	s.networkDown = false

	unlockState, lockErr := state.Lock(s.statePath)
	if lockErr != nil {
		s.mu.Unlock()
		return fmt.Errorf("блокировка состояния: %w", lockErr)
	}

	if s.restarting || s.reconnectStarting {
		s.stopRequested = true
		if s.stopReason == "" {
			s.stopReason = reason
		}
		unlockState()
		s.mu.Unlock()
		return nil
	}

	var snap *sysproxy.Snapshot
	var httpListen, socksListen string
	st, _ := state.Load(s.statePath)
	if st != nil {
		snap = st.SysproxySnapshot
	}
	// A tray instance may be closed while a separate CLI process owns the
	// active session. Stop() must not clear that process's state or unset its
	// system proxy; explicit cross-process shutdown uses StopActiveSession.
	if !s.active && s.engine == nil && HasForeignLiveOwner(st) {
		unlockState()
		s.mu.Unlock()
		return nil
	}
	if s.cfg != nil {
		httpListen = s.cfg.Sysproxy.HTTPListen
		socksListen = s.cfg.Sysproxy.SOCKSListen
	} else {
		if st != nil {
			httpListen = st.HTTPListen
			socksListen = st.SOCKSListen
		}
		if cfg, _, err := config.Load(s.configPath); err == nil && cfg != nil {
			if httpListen == "" {
				httpListen = cfg.Sysproxy.HTTPListen
			}
			if socksListen == "" {
				socksListen = cfg.Sysproxy.SOCKSListen
			}
		}
	}

	var firstErr error
	var unsetErr error
	if err := sysproxy.Unset(snap, httpListen, socksListen); err != nil {
		unsetErr = err
		firstErr = err
	}

	if s.watcher != nil {
		s.watcher.Stop()
		s.watcher = nil
	}

	eng := s.engine
	s.engine = nil
	s.active = false
	s.restarting = false
	s.reconnectStarting = false
	s.stopRequested = false
	s.stopReason = ""
	s.restartPending = false
	s.pendingCfg = nil
	s.cachedIP = ""
	s.cachedCountry = ""
	s.cachedIPTime = time.Time{}

	if st == nil {
		st = state.DefaultState()
	}
	st.ActiveSession = false
	st.PID = 0
	st.PIDIdentity = ""
	st.SessionID = ""
	st.CachedExternalIP = ""
	st.CachedCountry = ""
	st.NetworkDown = false
	st.Reconnecting = false
	st.ReconnectAttempt = 0
	st.NextReconnect = time.Time{}
	if unsetErr != nil {
		// Keep the snapshot and bound addresses so a later recovery attempt can
		// still restore the pre-session proxy.
		st.LastDisconnectReason = fmt.Sprintf("%s (ошибка снятия прокси: %v)", reason, unsetErr)
		st.SysproxySnapshot = snap
		st.HTTPListen = httpListen
		st.SOCKSListen = socksListen
	} else {
		st.LastDisconnectReason = reason
		st.SysproxySnapshot = nil
		st.HTTPListen = ""
		st.SOCKSListen = ""
	}
	if err := state.Save(s.statePath, st); err != nil {
		firstErr = errors.Join(firstErr, fmt.Errorf("сохранение состояния: %w", err))
	}
	unlockState()
	s.mu.Unlock()

	if eng != nil {
		if err := eng.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	s.emitEvent(Event{Type: EventDisconnected, Reason: reason})
	return firstErr
}

// IsActive returns whether the local session instance is running.
func (s *Session) IsActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// RTT returns the round-trip time measured by the engine.
func (s *Session) RTT() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine != nil {
		return s.engine.Status().RTT
	}
	return 0
}

// Config returns the currently loaded configuration.
func (s *Session) Config() *config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg == nil {
		cfg, _, err := config.Load(s.configPath)
		if err == nil {
			s.cfg = cfg
		}
	}
	return s.cfg
}

// CheckRTT queries upstream round-trip time via TCP connect probe.
func (s *Session) CheckRTT(ctx context.Context) (time.Duration, error) {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()

	if cfg == nil {
		var err error
		cfg, _, err = config.Load(s.configPath)
		if err != nil {
			return 0, err
		}
	}
	if cfg.Proxy.Host == "" || cfg.Proxy.Port <= 0 {
		return 0, ErrNoProxy
	}
	return engine.CheckProxy(ctx, cfg.Proxy.Host, cfg.Proxy.Port, 3*time.Second)
}

var defaultExternalIPURL = "https://ipinfo.io/json"

type ipCountryResponse struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
}

// CachedIP returns the currently cached external IP and country if it matches the current session mode and hasn't expired.
func (s *Session) CachedIP() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cachedIP != "" && time.Since(s.cachedIPTime) < 60*time.Second && s.cachedIPWasProxy == s.active {
		return s.cachedIP, s.cachedCountry
	}
	return "", ""
}

// ResetIPCache explicitly invalidates the in-memory and state.json external IP cache.
func (s *Session) ResetIPCache() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cachedIP = ""
	s.cachedCountry = ""
	s.cachedIPTime = time.Time{}
	if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
		st, err := state.Load(s.statePath)
		if err == nil && (st.CachedExternalIP != "" || st.CachedCountry != "") {
			st.CachedExternalIP = ""
			st.CachedCountry = ""
			_ = state.Save(s.statePath, st)
		}
		unlock()
	}
}

// GetExternalIP returns the external IP and country, using a 60-second cache.
// If active, the IP is fetched via local HTTP proxy; if direct, via direct HTTP request.
func (s *Session) GetExternalIP(ctx context.Context, force bool) (string, string, error) {
	s.mu.Lock()
	isActive := s.active
	var httpListen string
	if isActive && s.cfg != nil {
		httpListen = s.cfg.Sysproxy.HTTPListen
	}
	if !force && s.cachedIP != "" && time.Since(s.cachedIPTime) < 60*time.Second && s.cachedIPWasProxy == isActive {
		cachedIP := s.cachedIP
		cachedCountry := s.cachedCountry
		s.mu.Unlock()
		return cachedIP, cachedCountry, nil
	}
	s.mu.Unlock()

	ip, country, err := FetchExternalIP(ctx, httpListen)
	if err != nil {
		return "", "", err
	}

	s.mu.Lock()
	s.cachedIP = ip
	s.cachedCountry = country
	s.cachedIPTime = time.Now()
	s.cachedIPWasProxy = isActive
	if unlock, lockErr := state.Lock(s.statePath); lockErr == nil {
		st, err := state.Load(s.statePath)
		if err == nil {
			st.CachedExternalIP = ip
			st.CachedCountry = country
			_ = state.Save(s.statePath, st)
		}
		unlock()
	}
	s.mu.Unlock()

	return ip, country, nil
}

// FetchExternalIP queries https://ipinfo.io/json (with fallback to https://api.country.is/)
// either through the given proxy address or directly.
// In direct mode (httpProxyAddr == ""), Transport explicitly sets Proxy: nil to ignore environment proxy variables (e.g. HTTPS_PROXY).
// Returns public IP and country code (if available, e.g. "US"). If country is absent or unparseable, returns (ip, "", nil).
func FetchExternalIP(ctx context.Context, httpProxyAddr string) (string, string, error) {
	return fetchExternalIPFromURL(ctx, defaultExternalIPURL, httpProxyAddr)
}

func fetchExternalIPFromURL(ctx context.Context, apiURL, httpProxyAddr string) (string, string, error) {
	var transport *http.Transport
	if httpProxyAddr != "" {
		proxyURL, err := url.Parse("http://" + httpProxyAddr)
		if err != nil {
			return "", "", fmt.Errorf("parse proxy url: %w", err)
		}
		transport = &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			DialContext: (&net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		}
	} else {
		transport = &http.Transport{
			Proxy: nil, // explicitly direct, ignoring HTTPS_PROXY from environment
			DialContext: (&net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		}
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "curl/7.88.1")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		if apiURL == defaultExternalIPURL {
			return fetchExternalIPFromURL(ctx, "https://api.country.is/", httpProxyAddr)
		}
		return "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if apiURL == defaultExternalIPURL {
			return fetchExternalIPFromURL(ctx, "https://api.country.is/", httpProxyAddr)
		}
		return "", "", fmt.Errorf("http error: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", err
	}

	var res ipCountryResponse
	if err := json.Unmarshal(body, &res); err == nil && res.IP != "" {
		return strings.TrimSpace(res.IP), strings.TrimSpace(res.Country), nil
	}

	raw := strings.TrimSpace(string(body))
	if raw != "" && !strings.Contains(raw, "{") {
		return raw, "", nil
	}

	if apiURL == defaultExternalIPURL {
		return fetchExternalIPFromURL(ctx, "https://api.country.is/", httpProxyAddr)
	}

	return "", "", fmt.Errorf("unable to parse external IP from response")
}

// EffectiveListenAddrs returns the addresses a live session really bound,
// preferring state.json over the configured pair (ADR-025).
func EffectiveListenAddrs(cfg *config.Config, st *state.State) (string, string) {
	var httpListen, socksListen string
	if st != nil && st.ActiveSession {
		httpListen = st.HTTPListen
		socksListen = st.SOCKSListen
	}
	if cfg != nil {
		if httpListen == "" {
			httpListen = cfg.Sysproxy.HTTPListen
		}
		if socksListen == "" {
			socksListen = cfg.Sysproxy.SOCKSListen
		}
	}
	return httpListen, socksListen
}

// HasForeignLiveOwner reports whether state.json records an active session owned
// by another live process. That process owns its system proxy and its state
// record, so an inactive tray must not unwind either (ADR-025).
func HasForeignLiveOwner(st *state.State) bool {
	if st == nil || !st.ActiveSession || st.PID <= 0 || st.PID == os.Getpid() {
		return false
	}
	return RecordOwnerLiveness(st) != OwnerDead
}

// OwnerLiveness classifies the owner process recorded in state.json.
type OwnerLiveness int

const (
	// OwnerDead: PID is not alive or belongs to another process (identity mismatch).
	OwnerDead OwnerLiveness = iota
	// OwnerAlive: PID is alive and (when recorded) identity matches.
	OwnerAlive
	// OwnerUnknown: PID is alive but its identity could not be read (transient OS error).
	OwnerUnknown
)

// RecordOwnerLiveness classifies the recorded owner without conflating a
// transient identity read error with a dead process.
func RecordOwnerLiveness(st *state.State) OwnerLiveness {
	if st == nil || st.PID <= 0 {
		return OwnerDead
	}
	if !checkPIDAlive(st.PID) {
		return OwnerDead
	}
	if st.PIDIdentity == "" {
		return OwnerAlive // legacy/PID-only record
	}
	curID, err := currentProcessIdentity(st.PID)
	if err != nil || curID == "" {
		return OwnerUnknown
	}
	if curID != st.PIDIdentity {
		return OwnerDead // reused PID of an unrelated process
	}
	return OwnerAlive
}

// RecordOwnerAlive reports whether the recorded owner is definitely alive.
func RecordOwnerAlive(st *state.State) bool {
	return RecordOwnerLiveness(st) == OwnerAlive
}

// StopActiveSession cleanly requests the running session process (e.g. foreground CLI or tray)
// to terminate, and guarantees system proxy is unset.
type ownerClass int

const (
	ownerNotOwned ownerClass = iota
	ownerVerified
	ownerAmbiguous
)

// classifyRecordOwner decides whether the PID recorded in st belongs to a live
// gostpx owner process. A reused PID of an unrelated process (identity mismatch)
// is reported as ownerNotOwned; unknown identity (legacy record or OS error) is
// reported as ownerAmbiguous so callers fail closed without touching anything.
func classifyRecordOwner(st *state.State, pid int) (ownerClass, error) {
	if st == nil || !(st.ActiveSession || st.Reconnecting) || pid <= 0 {
		return ownerNotOwned, nil
	}
	if pid == os.Getpid() {
		return ownerVerified, nil
	}
	if !checkPIDAlive(pid) {
		return ownerNotOwned, nil
	}
	if st.PIDIdentity == "" {
		if !processIdentitySupported {
			// PID-only mode on an OS without process identity support.
			return ownerVerified, nil
		}
		return ownerAmbiguous, fmt.Errorf("запись владельца PID %d без pid_identity (старый формат или идентичность не записана)", pid)
	}
	curID, err := currentProcessIdentity(pid)
	if err != nil || curID == "" {
		if err == nil {
			err = errors.New("пустая идентичность")
		}
		return ownerAmbiguous, fmt.Errorf("не удалось получить идентичность процесса PID %d: %v", pid, err)
	}
	if curID != st.PIDIdentity {
		// PID belongs to an unrelated process now; the recorded owner is gone.
		return ownerNotOwned, nil
	}
	return ownerVerified, nil
}

// sameStopRecord reports whether two state records describe the exact same
// session record (ownership flags, identity, bound addresses and snapshot).
func sameStopRecord(a, b *state.State) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ActiveSession == b.ActiveSession &&
		a.Reconnecting == b.Reconnecting &&
		a.PID == b.PID &&
		a.SessionID == b.SessionID &&
		a.PIDIdentity == b.PIDIdentity &&
		a.HTTPListen == b.HTTPListen &&
		a.SOCKSListen == b.SOCKSListen &&
		a.NetworkDown == b.NetworkDown &&
		a.ReconnectAttempt == b.ReconnectAttempt &&
		a.NextReconnect.Equal(b.NextReconnect) &&
		reflect.DeepEqual(a.SysproxySnapshot, b.SysproxySnapshot)
}

// isCleanlyStoppedRecord reports whether st represents a session record that
// has been completely cleared by its owner's own graceful shutdown (no owner,
// no listeners, no snapshot, no active/reconnecting/network-down flags).
func isCleanlyStoppedRecord(st *state.State) bool {
	if st == nil {
		return false
	}
	return !st.ActiveSession &&
		!st.Reconnecting &&
		!st.NetworkDown &&
		st.ReconnectAttempt == 0 &&
		st.NextReconnect.IsZero() &&
		st.PID == 0 &&
		st.PIDIdentity == "" &&
		st.SessionID == "" &&
		st.HTTPListen == "" &&
		st.SOCKSListen == "" &&
		st.SysproxySnapshot == nil
}

func StopActiveSession(statePath string, reason string) error {
	st, err := state.Load(statePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("чтение состояния: %w", err)
	}
	var targetPID int
	if st != nil {
		targetPID = st.PID
	}
	weSignalledOwner := false
	pidReusedDuringWait := false
	if st != nil && (st.ActiveSession || st.Reconnecting) && targetPID > 0 && targetPID != os.Getpid() {
		cls, clsErr := classifyRecordOwner(st, targetPID)
		switch cls {
		case ownerAmbiguous:
			return fmt.Errorf("не могу подтвердить владельца сессии PID %d: %w", targetPID, clsErr)
		case ownerVerified:
			weSignalledOwner = true
			expectedIdentity := st.PIDIdentity
			_ = terminatePID(targetPID)
			deadline := time.Now().Add(stopWaitTimeout)
			for checkPIDAlive(targetPID) {
				// The PID may be reused by another process after our owner exits:
				// re-check its start-time identity on every step and stop waiting
				// once it no longer matches the owner we signalled.
				if curID, idErr := currentProcessIdentity(targetPID); idErr == nil && curID != "" && curID != expectedIdentity {
					pidReusedDuringWait = true
					break
				}
				if time.Now().After(deadline) {
					// Do not touch the proxy or state of a process that is still unwinding.
					return fmt.Errorf("процесс PID %d не завершился", targetPID)
				}
				time.Sleep(stopPollInterval)
			}
		case ownerNotOwned:
			// Dead owner or a reused PID of an unrelated process: nothing to signal.
		}
	}

	// Serialize with a new session's Start under the inter-process state lock:
	// ownership check, proxy change and state rewrite must be one critical section.
	unlockState, lockErr := state.Lock(statePath)
	if lockErr != nil {
		return fmt.Errorf("блокировка состояния: %w", lockErr)
	}
	defer unlockState()

	// The owner process is gone: re-read state to make sure no new session took
	// over while we waited (different PID, reused PID or a new session_id).
	curSt, loadErr := state.Load(statePath)
	if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		// Cannot verify ownership: do not touch anything.
		return fmt.Errorf("перечитывание состояния: %w", loadErr)
	}
	if pidReusedDuringWait {
		// The recorded PID was reused while we waited: fail closed before any
		// ownership branch; proxy and state stay untouched for a retry.
		return fmt.Errorf("PID %d переиспользован другим процессом во время ожидания; прокси и состояние не изменены", targetPID)
	}
	if curSt != nil {
		if (curSt.ActiveSession || curSt.Reconnecting) && curSt.PID == os.Getpid() {
			// The current process owns the live session; an external stop must not
			// unset its proxy or clear its state (use Session.Stop in-process).
			return nil
		}
		changed := !sameStopRecord(st, curSt)
		if changed {
			if weSignalledOwner && isCleanlyStoppedRecord(curSt) {
				// The verified owner we signalled finished its own graceful shutdown
				// (unset system proxy and cleared state.json with PID 0). Keep its record.
				return nil
			}
			cls, clsErr := classifyRecordOwner(curSt, curSt.PID)
			switch cls {
			case ownerAmbiguous:
				return fmt.Errorf("не могу подтвердить владельца сессии PID %d: %w", curSt.PID, clsErr)
			case ownerVerified:
				// A new/other live owner appeared: leave its proxy and state alone.
				return nil
			}
			// The record was replaced by another session's inactive/dead record:
			// it is not ours to clean. Report an explicit error; its own
			// stop/recovery handles the proxy.
			return fmt.Errorf("запись состояния изменена другим процессом (PID %d); прокси и состояние не изменены", curSt.PID)
		}
		cls, clsErr := classifyRecordOwner(curSt, curSt.PID)
		switch cls {
		case ownerAmbiguous:
			return fmt.Errorf("не могу подтвердить владельца сессии PID %d: %w", curSt.PID, clsErr)
		case ownerVerified:
			// A live verified owner appeared (or survived): leave proxy and state alone.
			return nil
		}
		st = curSt
	}

	var snap *sysproxy.Snapshot
	var httpListen, socksListen string
	if st != nil {
		snap = st.SysproxySnapshot
		httpListen = st.HTTPListen
		socksListen = st.SOCKSListen
	}
	if httpListen == "" || socksListen == "" {
		configPath, _ := config.DefaultConfigPath()
		if cfg, _, err := config.Load(configPath); err == nil && cfg != nil {
			if httpListen == "" {
				httpListen = cfg.Sysproxy.HTTPListen
			}
			if socksListen == "" {
				socksListen = cfg.Sysproxy.SOCKSListen
			}
		}
	}
	if httpListen == "" && socksListen == "" {
		// Never call Unset with empty addresses: empty match would clear any live proxy.
		defaults := config.DefaultConfig()
		httpListen = defaults.Sysproxy.HTTPListen
		socksListen = defaults.Sysproxy.SOCKSListen
	}

	if unsetErr := sysproxy.Unset(snap, httpListen, socksListen); unsetErr != nil {
		return fmt.Errorf("снятие системного прокси: %w", unsetErr)
	}

	if st != nil {
		st.ActiveSession = false
		st.PID = 0
		st.PIDIdentity = ""
		st.SessionID = ""
		st.HTTPListen = ""
		st.SOCKSListen = ""
		st.LastDisconnectReason = reason
		st.CachedExternalIP = ""
		st.CachedCountry = ""
		st.SysproxySnapshot = nil
		st.NetworkDown = false
		st.Reconnecting = false
		st.ReconnectAttempt = 0
		st.NextReconnect = time.Time{}
		if saveErr := state.Save(statePath, st); saveErr != nil {
			return fmt.Errorf("сохранение состояния: %w", saveErr)
		}
	}
	return nil
}

var (
	stopWaitTimeout  = 10 * time.Second
	stopPollInterval = 100 * time.Millisecond
)

func newSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// RecoveryStatus describes the result of inspecting dangling system proxy settings.
type RecoveryStatus struct {
	Recovered bool
	Occupied  bool
	Service   string
	Addr      string
}

// RecoverDanglingProxy implements R4 from HANDOFF §0: checks if system proxy
// points to our configured HTTPListen without a live session, and removes it
// only if the port has no active listener (e.g. third-party proxy).
func RecoverDanglingProxy(configPath, statePath string) (RecoveryStatus, error) {
	st, _ := state.Load(statePath)
	if st != nil && st.ActiveSession && RecordOwnerLiveness(st) != OwnerDead {
		return RecoveryStatus{}, nil
	}
	unlock, lockErr := state.Lock(statePath)
	if lockErr != nil {
		return RecoveryStatus{}, fmt.Errorf("блокировка состояния: %w", lockErr)
	}
	defer unlock()
	// Re-check ownership under the lock: a session may have started meanwhile.
	st, _ = state.Load(statePath)
	if st != nil && st.ActiveSession && RecordOwnerLiveness(st) != OwnerDead {
		return RecoveryStatus{}, nil
	}

	cur, err := sysproxy.Current()
	if err != nil || cur == nil || !cur.Enabled {
		return RecoveryStatus{}, nil
	}

	cfg, _, err := config.Load(configPath)
	if err != nil {
		cfg = config.DefaultConfig()
	}

	httpListen := ""
	socksListen := ""
	if st != nil {
		httpListen = st.HTTPListen
		socksListen = st.SOCKSListen
	}
	if httpListen == "" {
		httpListen = cfg.Sysproxy.HTTPListen
	}
	if socksListen == "" {
		socksListen = cfg.Sysproxy.SOCKSListen
	}

	listenHost, listenPort, err := parseHostPort(httpListen)
	if err != nil {
		return RecoveryStatus{}, err
	}

	matches := (cur.HTTPHost == listenHost ||
		(listenHost == "0.0.0.0" && (cur.HTTPHost == "127.0.0.1" || cur.HTTPHost == "localhost")) ||
		(listenHost == "127.0.0.1" && (cur.HTTPHost == "localhost" || cur.HTTPHost == "127.0.0.1"))) &&
		cur.HTTPPort == listenPort

	if matches {
		dialHost := cur.HTTPHost
		if dialHost == "0.0.0.0" || dialHost == "" {
			dialHost = "127.0.0.1"
		}
		targetAddr := net.JoinHostPort(dialHost, strconv.Itoa(cur.HTTPPort))

		// Check if the port has an active listener (e.g. SwiftBar or another proxy).
		// If someone is listening, DO NOT touch system proxy settings!
		conn, dialErr := net.DialTimeout("tcp", targetAddr, 500*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return RecoveryStatus{
				Occupied: true,
				Service:  cur.Service,
				Addr:     targetAddr,
			}, nil
		}

		var snap *sysproxy.Snapshot
		if st != nil {
			snap = st.SysproxySnapshot
		}
		if err := sysproxy.Unset(snap, httpListen, socksListen); err != nil {
			return RecoveryStatus{Service: cur.Service, Addr: targetAddr}, err
		}
		if st == nil {
			st = state.DefaultState()
		}
		st.ActiveSession = false
		st.PID = 0
		st.PIDIdentity = ""
		st.LastDisconnectReason = "зависший прокси снят при старте"
		st.CachedExternalIP = ""
		st.CachedCountry = ""
		st.SysproxySnapshot = nil
		if err := state.Save(statePath, st); err != nil {
			return RecoveryStatus{
				Recovered: true,
				Service:   cur.Service,
				Addr:      targetAddr,
			}, fmt.Errorf("сохранение состояния после восстановления прокси: %w", err)
		}
		return RecoveryStatus{
			Recovered: true,
			Service:   cur.Service,
			Addr:      targetAddr,
		}, nil
	}

	return RecoveryStatus{}, nil
}

func parseHostPort(addr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port in %q", addr)
	}
	return host, port, nil
}
