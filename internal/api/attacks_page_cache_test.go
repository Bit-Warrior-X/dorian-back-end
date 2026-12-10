package api

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vue-project-backend/internal/store"
)

func TestAttacksPageCache(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newAttacksPageCache(5 * time.Second)
	c.now = func() time.Time { return now }

	var loads atomic.Int32
	release := make(chan struct{})
	load := func(ctx context.Context) ([]store.SecurityEventPeriod, error) {
		loads.Add(1)
		<-release
		return []store.SecurityEventPeriod{{ReqID: "a"}}, nil
	}
	key := attacksPageKey(store.TrafficScope{}, 0, 31, time.Time{}, time.Time{}, "")

	// Concurrent callers share one load.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			page, err := c.get(context.Background(), key, load)
			if err != nil || len(page) != 1 || page[0].ReqID != "a" {
				t.Errorf("get = %v, %v", page, err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := loads.Load(); n != 1 {
		t.Fatalf("loads = %d, want 1", n)
	}

	// Fresh within the TTL, reloaded after it.
	now = now.Add(4 * time.Second)
	if _, err := c.get(context.Background(), key, load); err != nil || loads.Load() != 1 {
		t.Fatalf("within ttl: loads = %d, err %v", loads.Load(), err)
	}
	now = now.Add(2 * time.Second)
	if _, err := c.get(context.Background(), key, load); err != nil || loads.Load() != 2 {
		t.Fatalf("after ttl: loads = %d, err %v", loads.Load(), err)
	}

	// Different scopes never share a page.
	restricted := attacksPageKey(store.TrafficScope{ServerIDs: []int64{7}, Restricted: true}, 0, 31, time.Time{}, time.Time{}, "")
	if restricted == key {
		t.Fatal("scoped key equals unscoped key")
	}
	if _, err := c.get(context.Background(), restricted, load); err != nil || loads.Load() != 3 {
		t.Fatalf("scoped: loads = %d, err %v", loads.Load(), err)
	}

	// Errors are not cached.
	failKey := attacksPageKey(store.TrafficScope{}, 0, 31, time.Time{}, time.Time{}, "l4")
	var fails atomic.Int32
	fail := func(ctx context.Context) ([]store.SecurityEventPeriod, error) {
		fails.Add(1)
		return nil, errors.New("db down")
	}
	for i := 0; i < 2; i++ {
		if _, err := c.get(context.Background(), failKey, fail); err == nil {
			t.Fatal("want error")
		}
	}
	if fails.Load() != 2 {
		t.Fatalf("failed loads = %d, want 2 (errors must not be cached)", fails.Load())
	}

	// A waiter that gives up does not cancel the load for others.
	slow := make(chan struct{})
	slowKey := attacksPageKey(store.TrafficScope{ServerID: 3}, 0, 31, time.Time{}, time.Time{}, "")
	var loadErr error
	done := make(chan struct{})
	go func() {
		_, loadErr = c.get(context.Background(), slowKey, func(ctx context.Context) ([]store.SecurityEventPeriod, error) {
			<-slow
			return nil, ctx.Err()
		})
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.get(ctx, slowKey, load); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled waiter err = %v", err)
	}
	close(slow)
	<-done
	if loadErr != nil {
		t.Fatalf("load saw cancelled context: %v", loadErr)
	}
}
