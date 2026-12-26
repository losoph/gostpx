package netwatch

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestShouldEmitWake(t *testing.T) {
	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	if shouldEmitWake(base, base.Add(5*time.Second), 15*time.Second) {
		t.Fatal("normal 5s tick must not be treated as wake")
	}
	if !shouldEmitWake(base, base.Add(40*time.Second), 15*time.Second) {
		t.Fatal("35s wall-clock gap after sleep must emit wake")
	}
	if shouldEmitWake(base, base.Add(15*time.Second), 15*time.Second) {
		t.Fatal("gap equal to threshold must not emit wake")
	}
}

func TestHasRelevantRouteMessage(t *testing.T) {
	mk := func(typ byte) []byte {
		b := make([]byte, 16)
		b[0] = 16
		b[3] = typ
		return b
	}
	for _, typ := range []byte{rtmAdd, rtmDelete, rtmNewAddr, rtmDelAddr, rtmIfInfo, rtmIfInfo2} {
		if !hasRelevantRouteMessage(mk(typ)) {
			t.Fatalf("route message type %d must be relevant", typ)
		}
	}
	for _, typ := range []byte{0, 5, 9, 255} {
		if hasRelevantRouteMessage(mk(typ)) {
			t.Fatalf("route message type %d must be ignored", typ)
		}
	}
	if hasRelevantRouteMessage([]byte{0xff, 0xff, 0, rtmAdd}) {
		t.Fatal("malformed message length must not match")
	}
	two := append(mk(255), mk(rtmIfInfo)...)
	if !hasRelevantRouteMessage(two) {
		t.Fatal("relevant second message was missed")
	}
	if hasRelevantRouteMessage(nil) || hasRelevantRouteMessage([]byte{1, 2}) {
		t.Fatal("short buffers must not match")
	}
}

func TestDebouncerCoalescesBurst(t *testing.T) {
	var n atomic.Int32
	d := newDebouncer(30*time.Millisecond, func() { n.Add(1) })
	defer d.Close()
	for i := 0; i < 5; i++ {
		d.Trigger()
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if got := n.Load(); got != 1 {
		t.Fatalf("debounced burst produced %d emissions, want 1", got)
	}
	d.Close()
	d.Trigger()
	time.Sleep(80 * time.Millisecond)
	if got := n.Load(); got != 1 {
		t.Fatalf("Trigger after Close still emitted: %d", got)
	}
}

func TestWatcherOpenCloseIdempotent(t *testing.T) {
	w, err := New()
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if w.Events() == nil {
		t.Fatal("Events() returned nil channel")
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}
	select {
	case _, ok := <-w.Events():
		if ok {
			t.Fatal("received an event after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Events channel was not closed by Close()")
	}
}

func TestWatcherNoSpuriousWakeOnNormalTicks(t *testing.T) {
	prevInterval, prevGap := wakeInterval, wakeGap
	wakeInterval, wakeGap = 10*time.Millisecond, time.Second
	defer func() { wakeInterval, wakeGap = prevInterval, prevGap }()

	w, err := New()
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = w.Close() }()

	select {
	case ev := <-w.Events():
		t.Fatalf("unexpected event on normal ticks: %+v", ev)
	case <-time.After(80 * time.Millisecond):
	}
}

func TestDebouncerCloseWaitsForActiveCallback(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	d := newDebouncer(10*time.Millisecond, func() {
		close(started)
		<-release
	})
	d.Trigger()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("debounced callback did not start")
	}
	closed := make(chan struct{})
	go func() {
		d.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while callback was still running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not return after callback finished")
	}
}
