package api

import (
	"context"
	"fmt"
	"sync"
	"time"

	"vue-project-backend/internal/store"
)

// attacksPageCache shares /analytics/attacks pages between requests for a few
// seconds. Every open panel tab polls the attack inbox (AttackAlertHost, every
// 8s) and one page costs about a second of aggregation over security_events, so
// tabs and users with the same view wait for one query instead of each running
// their own. The key holds the caller's resolved scope, so users with
// different edge access never share a page. Errors are not cached.
type attacksPageCache struct {
	mu      sync.Mutex
	entries map[string]*attacksPageEntry
	now     func() time.Time
	ttl     time.Duration
}

type attacksPageEntry struct {
	at      time.Time
	page    []store.SecurityEventPeriod
	err     error
	running chan struct{} // closed when the load in flight finishes
}

const (
	attacksPageTTL        = 5 * time.Second
	attacksPageMaxEntries = 256
)

var panelAttacksPages = newAttacksPageCache(attacksPageTTL)

func newAttacksPageCache(ttl time.Duration) *attacksPageCache {
	return &attacksPageCache{entries: map[string]*attacksPageEntry{}, now: time.Now, ttl: ttl}
}

func attacksPageKey(scope store.TrafficScope, offset, limit int, start, end time.Time, layer string) string {
	return fmt.Sprintf("%d|%v|%d|%s|%t|%t|%d|%d|%s|%d|%d",
		scope.ServerID, scope.ServerIDs, scope.SiteID, scope.Domain, scope.Restricted, scope.SiteOwned,
		offset, limit, layer, start.UnixNano(), end.UnixNano())
}

// get returns the cached page for key or runs load. ctx only bounds how long
// this caller waits; load runs on its own context so one caller leaving does not
// fail the others waiting on it. The returned slice is shared: do not modify it.
func (c *attacksPageCache) get(ctx context.Context, key string, load func(context.Context) ([]store.SecurityEventPeriod, error)) ([]store.SecurityEventPeriod, error) {
	c.mu.Lock()
	if entry := c.entries[key]; entry != nil {
		if running := entry.running; running != nil {
			c.mu.Unlock()
			select {
			case <-running:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			c.mu.Lock()
			page, err := entry.page, entry.err
			c.mu.Unlock()
			return page, err
		}
		if entry.err == nil && c.now().Sub(entry.at) < c.ttl {
			page := entry.page
			c.mu.Unlock()
			return page, nil
		}
	}
	if len(c.entries) >= attacksPageMaxEntries {
		c.pruneLocked()
	}
	entry := &attacksPageEntry{running: make(chan struct{})}
	c.entries[key] = entry
	c.mu.Unlock()

	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	page, err := load(loadCtx)
	cancel()

	c.mu.Lock()
	entry.page, entry.err, entry.at = page, err, c.now()
	close(entry.running)
	entry.running = nil
	if err != nil && c.entries[key] == entry {
		delete(c.entries, key)
	}
	c.mu.Unlock()
	return page, err
}

// pruneLocked drops finished entries past their TTL; if every entry is still
// fresh it clears the finished ones so the map stays bounded.
func (c *attacksPageCache) pruneLocked() {
	now := c.now()
	for key, entry := range c.entries {
		if entry.running == nil && now.Sub(entry.at) >= c.ttl {
			delete(c.entries, key)
		}
	}
	if len(c.entries) < attacksPageMaxEntries {
		return
	}
	for key, entry := range c.entries {
		if entry.running == nil {
			delete(c.entries, key)
		}
	}
}
