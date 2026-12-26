// Package netwatch reports coarse hints about network changes: interface/route
// events and wall-clock jumps after sleep. It never reports whether the network
// works; the session uses events only to retry VerifyUpstream sooner.
package netwatch

import (
	"sync"
	"sync/atomic"
	"time"
)

type EventKind string

const (
	EventChange EventKind = "change"
	EventWake   EventKind = "wake"
)

type Event struct {
	Kind EventKind
	At   time.Time
}

// Darwin route message types (sys/route.h).
const (
	rtmAdd     = 1
	rtmDelete  = 2
	rtmNewAddr = 12
	rtmDelAddr = 13
	rtmIfInfo  = 14
	rtmIfInfo2 = 18
)

var (
	wakeInterval = 5 * time.Second
	wakeGap      = 15 * time.Second
	debounceDur  = 500 * time.Millisecond
)

func shouldEmitWake(prevWall, nowWall time.Time, threshold time.Duration) bool {
	return nowWall.Sub(prevWall) > threshold
}

func isRelevantRouteType(t byte) bool {
	switch t {
	case rtmAdd, rtmDelete, rtmNewAddr, rtmDelAddr, rtmIfInfo, rtmIfInfo2:
		return true
	}
	return false
}

// hasRelevantRouteMessage walks BSD routing messages (rt_msghdr: bytes 0-1 are
// rtm_msglen, byte 3 is rtm_type) and reports whether any message is about an
// address, interface or route change.
func hasRelevantRouteMessage(buf []byte) bool {
	for len(buf) >= 4 {
		msgLen := int(buf[0]) | int(buf[1])<<8
		if msgLen < 4 || msgLen > len(buf) {
			return false
		}
		if isRelevantRouteType(buf[3]) {
			return true
		}
		buf = buf[msgLen:]
	}
	return false
}

type debouncer struct {
	mu     sync.Mutex
	dur    time.Duration
	timer  *time.Timer
	fn     func()
	closed bool
	active int
	idle   *sync.Cond
}

func newDebouncer(dur time.Duration, fn func()) *debouncer {
	d := &debouncer{dur: dur, fn: fn}
	d.idle = sync.NewCond(&d.mu)
	return d
}

func (d *debouncer) Trigger() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	d.timer = time.AfterFunc(d.dur, func() {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return
		}
		d.active++
		d.mu.Unlock()
		d.fn()
		d.mu.Lock()
		d.active--
		if d.active == 0 {
			d.idle.Broadcast()
		}
		d.mu.Unlock()
	})
}

func (d *debouncer) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	for d.active > 0 {
		d.idle.Wait()
	}
}

type routeSource interface {
	Read(buf []byte) (int, error)
	Close() error
	TimedOut(err error) bool
	Interrupted(err error) bool
}

// Watcher emits network hint events. Events are coalesced and non-blocking:
// a slow consumer drops hints instead of stalling the watcher.
type Watcher struct {
	ch        chan Event
	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	closed    atomic.Bool
	stopErr   error
	source    routeSource
}

// New opens the platform route source when available and starts the wake
// detector. A missing route source degrades to wake hints only.
func New() (*Watcher, error) {
	w := &Watcher{
		ch:     make(chan Event, 8),
		stopCh: make(chan struct{}),
	}
	if src, err := newRouteSource(); err == nil && src != nil {
		w.source = src
	}
	w.wg.Add(1)
	go w.wakeLoop()
	if w.source != nil {
		w.wg.Add(1)
		go w.routeLoop()
	}
	return w, nil
}

func (w *Watcher) Events() <-chan Event {
	return w.ch
}

func (w *Watcher) emit(ev Event) {
	select {
	case w.ch <- ev:
	default:
	}
}

func (w *Watcher) wakeLoop() {
	defer w.wg.Done()
	interval := wakeInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	prev := time.Now().Round(0)
	for {
		select {
		case <-w.stopCh:
			return
		case now := <-ticker.C:
			wall := now.Round(0)
			if shouldEmitWake(prev, wall, wakeGap) {
				w.emit(Event{Kind: EventWake, At: now})
			}
			prev = wall
		}
	}
}

func (w *Watcher) routeLoop() {
	defer w.wg.Done()
	deb := newDebouncer(debounceDur, func() {
		w.emit(Event{Kind: EventChange, At: time.Now()})
	})
	defer deb.Close()
	buf := make([]byte, 4096)
	for {
		if w.closed.Load() {
			return
		}
		select {
		case <-w.stopCh:
			return
		default:
		}
		n, err := w.source.Read(buf)
		if w.closed.Load() {
			return
		}
		if err != nil {
			if w.source.TimedOut(err) || w.source.Interrupted(err) {
				continue
			}
			return
		}
		if n > 0 && hasRelevantRouteMessage(buf[:n]) {
			deb.Trigger()
		}
	}
}

func (w *Watcher) Close() error {
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		close(w.stopCh)
		if w.source != nil {
			w.stopErr = w.source.Close()
		}
		w.wg.Wait()
		close(w.ch)
	})
	return w.stopErr
}
