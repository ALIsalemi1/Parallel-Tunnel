package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/yamux"
)

func testCarrier(t *testing.T, m *telemetry) *carrier {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = false
	observed := observeConn(a, m)
	client, err := yamux.Client(observed, cfg)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := yamux.Server(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); peer.Close() })
	return &carrier{session: client, observed: observed, lifetime: t.Context()}
}

func TestQueueReservesOnlyAvailableSlots(t *testing.T) {
	p := newPool()
	_, first := p.acquire(2, nil)
	_, second := p.acquire(2, nil)
	_, third := p.acquire(2, nil)
	_, fourth := p.acquire(2, nil)
	p.abandon(second)
	c := testCarrier(t, newTelemetry("server"))
	p.add(c)
	if first.assigned != c || third.assigned != c || fourth.assigned != nil || c.active != 2 || p.waiters.Len() != 1 {
		t.Fatal("wrong reservations after carrier arrival")
	}
	select {
	case <-fourth.ready:
		t.Fatal("woke more waiters than available slots")
	default:
	}
	p.abandon(first)
	if fourth.assigned != c || p.waiters.Len() != 0 || c.active != 2 {
		t.Fatal("lost reservation after cancellation")
	}
	_, next := p.acquire(2, nil)
	_, last := p.acquire(2, nil)
	p.release(c)
	if next.assigned != c || last.assigned != nil {
		t.Fatal("release did not wake exactly one FIFO waiter")
	}
	c.session.Close()
	p.remove(c)
	p.release(c)
	p.release(c)
	if last.assigned != nil || c.active != 0 {
		t.Fatal("assigned a closed session")
	}
	p.abandon(last)
}

func TestQueueConcurrentCancellation(t *testing.T) {
	p := newPool()
	c := testCarrier(t, newTelemetry("server"))
	p.add(c)
	for range 500 {
		held, _ := p.acquire(1, nil)
		_, cancelled := p.acquire(1, nil)
		_, next := p.acquire(1, nil)
		var wg sync.WaitGroup
		wg.Go(func() { p.abandon(cancelled) })
		wg.Go(func() { p.release(held) })
		wg.Wait()
		if next.assigned != c || c.active != 1 || p.waiters.Len() != 0 {
			t.Fatal("capacity leak")
		}
		p.release(c)
	}
}

func TestAdaptiveCarrierChoice(t *testing.T) {
	m := newTelemetry("server")
	p := newPool()
	slow, fast := testCarrier(t, m), testCarrier(t, m)
	slow.observed.recordProbe(220*time.Millisecond, nil)
	fast.observed.recordProbe(25*time.Millisecond, nil)
	fast.active = 1
	p.add(slow)
	p.add(fast)
	check := func(want *carrier, skip map[*carrier]bool, threshold time.Duration) {
		t.Helper()
		got, _ := p.acquireAvoidingStalls(8, skip, threshold)
		if got != want {
			t.Fatal("unexpected carrier")
		}
		p.release(got)
	}
	check(slow, nil, 0)
	p.adaptive = true
	check(fast, nil, 0)
	check(slow, map[*carrier]bool{fast: true}, 0)
	fast.active = 5
	check(slow, nil, 0)
	fast.active = 1
	fast.observed.writingSince.Store(time.Now().Add(-2 * time.Second).UnixNano())
	check(slow, nil, time.Second)
	slow.observed.writingSince.Store(time.Now().Add(-2 * time.Second).UnixNano())
	check(slow, nil, time.Second)
	fast.observed.recordProbe(0, errors.New("timeout"))
	check(slow, nil, 0)
	fast.observed.recordProbe(20*time.Millisecond, nil)
	check(fast, nil, 0)
	slow.active = 8
	fast.active = 8
	if got, w := p.acquire(8, nil); got != nil {
		t.Fatal("capacity exceeded")
	} else {
		p.abandon(w)
	}
}

func TestCarrierProbeTelemetry(t *testing.T) {
	m := newTelemetry("server")
	c := testCarrier(t, m)
	m.register(c.observed)
	defer m.unregister(c.observed)
	if _, ok := m.snapshot()["mean_smoothed_rtt_ms"]; ok {
		t.Fatal("missing samples reported as zero latency")
	}
	c.observed.recordProbe(40*time.Millisecond, nil)
	c.observed.recordProbe(80*time.Millisecond, nil)
	s := m.snapshot()
	if s["mean_smoothed_rtt_ms"] != float64(50) || s["max_smoothed_rtt_ms"] != float64(50) || s["max_rtt_carrier_id"] != c.observed.id || s["probe_success_total"] != uint64(2) {
		t.Fatalf("bad smoothed sample: %v", s)
	}
	c.observed.recordProbe(0, errors.New("timeout"))
	s = m.snapshot()
	if s["probe_failed_carriers"] != 1 || s["probe_error_total"] != uint64(1) || s["rtt_sampled_carriers"] != 0 {
		t.Fatal("failed probe not accounted for")
	}
	done := make(chan struct{})
	go func() { defer close(done); c.sampleUntilClosed(10 * time.Millisecond) }()
	deadline := time.Now().Add(2 * time.Second)
	for m.probeOK.Load() == 2 {
		if time.Now().After(deadline) {
			t.Fatal("no real yamux probe")
		}
		time.Sleep(time.Millisecond)
	}
	if c.observed.rttNS.Load() <= 0 {
		t.Fatal("probe did not recover")
	}
	c.session.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("probe loop leaked")
	}
}

func TestAdaptiveRequiresTelemetry(t *testing.T) {
	err := run(context.Background(), []string{"server", "-adaptive", "-stats-interval=0"})
	if err == nil || !strings.Contains(err.Error(), "adaptive requires") {
		t.Fatalf("got %v", err)
	}
}

func TestQueueDeadlineRemovesWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPool()
		m := newTelemetry("server")
		ctx := context.WithValue(t.Context(), telemetryKey{}, m)
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		queued := func() int {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.waiters.Len()
		}
		go forwardStream(ctx, left, p, 1)
		synctest.Wait()
		if queued() != 1 {
			t.Fatal("missing queue entry")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if queued() != 0 || m.waiting.Load() != 0 || m.queueTimeouts.Load() != 1 {
			t.Fatal("timed out waiter not cleaned up")
		}
	})
}
