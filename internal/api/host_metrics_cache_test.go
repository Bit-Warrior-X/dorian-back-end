package api

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vue-project-backend/internal/remotesvc"
)

func TestHostMetricsCache(t *testing.T) {
	var calls atomic.Int32
	fail := atomic.Bool{}
	gate := make(chan struct{})
	close(gate)
	gateMu := sync.Mutex{}
	cache := newHostMetricsCache(func(ctx context.Context, target remotesvc.SSHTarget) (remotesvc.HostMetrics, error) {
		gateMu.Lock()
		g := gate
		gateMu.Unlock()
		<-g
		calls.Add(1)
		if fail.Load() {
			return remotesvc.HostMetrics{}, errors.New("ssh: unable to authenticate")
		}
		return remotesvc.HostMetrics{Hostname: target.Host}, nil
	})
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cache.now = func() time.Time { return now }
	ctx := context.Background()
	target := remotesvc.SSHTarget{Host: "203.0.113.5", User: "root", Password: "a", Port: "22"}

	m, err := cache.get(ctx, 1, target)
	if err != nil || m.Hostname != "203.0.113.5" || calls.Load() != 1 {
		t.Fatalf("first probe: %+v %v calls=%d", m, err, calls.Load())
	}
	now = now.Add(5 * time.Second)
	if _, _ = cache.get(ctx, 1, target); calls.Load() != 1 {
		t.Fatalf("fresh result not reused, calls=%d", calls.Load())
	}
	now = now.Add(6 * time.Second)
	if _, _ = cache.get(ctx, 1, target); calls.Load() != 2 {
		t.Fatalf("stale result reused, calls=%d", calls.Load())
	}

	// New credentials: probe again even though the result is fresh.
	changed := target
	changed.Password = "b"
	if _, _ = cache.get(ctx, 1, changed); calls.Load() != 3 {
		t.Fatalf("credential change did not re-probe, calls=%d", calls.Load())
	}

	// Failures back off for a minute.
	fail.Store(true)
	now = now.Add(11 * time.Second)
	if _, err := cache.get(ctx, 2, target); err == nil || calls.Load() != 4 {
		t.Fatalf("failing probe: err=%v calls=%d", err, calls.Load())
	}
	now = now.Add(30 * time.Second)
	if _, err := cache.get(ctx, 2, target); err == nil || calls.Load() != 4 {
		t.Fatalf("failure retried too soon: err=%v calls=%d", err, calls.Load())
	}
	now = now.Add(31 * time.Second)
	fail.Store(false)
	if _, err := cache.get(ctx, 2, target); err != nil || calls.Load() != 5 {
		t.Fatalf("failure not retried after backoff: err=%v calls=%d", err, calls.Load())
	}

	// Concurrent callers share one probe in flight.
	block := make(chan struct{})
	gateMu.Lock()
	gate = block
	gateMu.Unlock()
	now = now.Add(time.Minute)
	before := calls.Load()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := cache.get(ctx, 3, target); err != nil {
				t.Errorf("shared probe: %v", err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(block)
	wg.Wait()
	if got := calls.Load() - before; got != 1 {
		t.Fatalf("concurrent callers made %d probes, want 1", got)
	}

	// A waiter that gives up gets its own context error; the probe still lands.
	block2 := make(chan struct{})
	gateMu.Lock()
	gate = block2
	gateMu.Unlock()
	now = now.Add(time.Minute)
	go func() { _, _ = cache.get(ctx, 4, target) }()
	time.Sleep(20 * time.Millisecond)
	short, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if _, err := cache.get(short, 4, target); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter err = %v, want deadline", err)
	}
	close(block2)
}
